import hashlib
import io
import json
import subprocess
import zipfile
from copy import deepcopy

import pytest

import manifest_diff.publish as publish_module
from manifest_diff.publish import BOT_ID, WORKFLOW, ApiError, api, artifact, publish, unpack
from manifest_diff.report import MARKER, markdown, validate

CTX = {"repo": "example/demo", "pr": 7, "base": "a" * 40, "head": "b" * 40, "run": 12, "attempt": 1}
REPORT = {
    "counts": {"Added": 0, "Modified": 0, "Removed": 0},
    "changes": [],
    "errors": [],
    "targets": [],
    "truncated": False,
    "risks": [],
    "risks_omitted": 0,
}


def pack(data, path="report.json"):
    sink = io.BytesIO()
    with zipfile.ZipFile(sink, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(path, json.dumps(data))
    raw = sink.getvalue()
    return raw, "sha256:" + hashlib.sha256(raw).hexdigest()


class Service:
    def __init__(self):
        self.pr = {
            "number": 7,
            "state": "open",
            "head": {"sha": CTX["head"]},
            "base": {"sha": CTX["base"], "repo": {"full_name": CTX["repo"]}},
        }
        self.raw, digest = pack({"version": 2, "context": CTX, "report": REPORT})
        self.run = {
            "id": 12,
            "run_attempt": 1,
            "event": "pull_request_target",
            "path": WORKFLOW,
            "workflow_id": 3,
            "head_sha": CTX["base"],
            "repository": {"id": 4, "full_name": CTX["repo"]},
        }
        self.meta = {
            "id": 9,
            "name": "semantic-diff-12-1",
            "expired": False,
            "size_in_bytes": len(self.raw),
            "digest": digest,
            "workflow_run": {"id": 12, "repository_id": 4, "head_sha": CTX["base"]},
        }
        self.comments = [{"id": 123, "body": MARKER + "\n", "user": {"id": 1, "login": "outsider"}}]
        self.writes = []

    def __call__(self, path, method="GET", body=None, binary=False):
        if method != "GET":
            self.writes.append(method)
            if method == "POST":
                self.comments.append(
                    {
                        "id": 456,
                        "body": body["body"],
                        "user": {"id": BOT_ID, "login": "github-actions[bot]"},
                    }
                )
            elif method == "PATCH":
                assert path.endswith("/456")
                self.comments[1]["body"] = body["body"]
            else:
                self.comments = [c for c in self.comments if not path.endswith("/" + str(c["id"]))]
            return
        if "/runs/" in path:
            return self.run
        if "/workflows/" in path:
            assert path.endswith("/workflows/manifest-diff.yaml")
            return {"id": 3, "path": WORKFLOW}
        if path.endswith("/zip"):
            assert binary
            return self.raw
        if "/artifacts/" in path:
            return self.meta
        if "/pulls/" in path:
            return self.pr
        return self.comments


def test_idempotent_owned_comment_and_staleness():
    service = Service()
    publish(CTX, 9, service)
    publish(CTX, 9, service)
    assert service.writes == ["POST"]
    service.comments[1]["body"] = MARKER + "\nold"
    service.comments.append({**service.comments[1], "id": 999})
    publish(CTX, 9, service)
    assert service.writes == ["POST", "PATCH", "DELETE"] and len(service.comments) == 2
    service.pr["head"]["sha"] = "c" * 40
    assert "superseded" in publish(CTX, 9, service)
    assert service.comments[0]["body"] == MARKER + "\n"


@pytest.mark.parametrize(
    ("obj", "key", "value"),
    [
        ("meta", "name", "semantic-diff-12-2"),
        ("meta", "expired", True),
        ("meta", "id", 10),
        ("meta", "digest", "sha256:wrong"),
        ("meta", "workflow_run", {"id": 999}),
        ("run", "event", "pull_request"),
        ("run", "path", "another.yml"),
        ("run", "workflow_id", 999),
        ("run", "run_attempt", 2),
        ("run", "repository", {"id": 4, "full_name": "other/repo"}),
    ],
)
def test_reject_provenance(obj, key, value):
    service = Service()
    getattr(service, obj)[key] = value
    with pytest.raises(ValueError):
        artifact(CTX, 9, service)
    assert not service.writes


@pytest.mark.parametrize("path", ["../report.json", "dir/report.json", "/report.json"])
def test_reject_archive_names(path):
    raw, digest = pack({}, path)
    with pytest.raises(ValueError):
        unpack(raw, digest, CTX)


@pytest.mark.parametrize("key", list(CTX))
def test_envelope_binding(key):
    raw, digest = pack({"version": 2, "context": {**CTX, key: "wrong"}, "report": REPORT})
    with pytest.raises(ValueError):
        unpack(raw, digest, CTX)


def test_malformed_report_and_zip_bomb():
    with pytest.raises(ValueError):
        validate({**REPORT, "changes": ["shell command"]})
    raw, digest = pack("x" * 1_100_000)
    with pytest.raises(ValueError):
        unpack(raw, digest, CTX)


def test_markdown_and_size():
    report = deepcopy(REPORT)
    report["counts"]["Modified"] = 1
    report["changes"] = [
        {
            "target": "prod",
            "app": "api",
            "env": "prod",
            "resource": ["", "Secret", "prod", "sample"],
            "status": "Modified",
            "fields": [["data.x", "<img src=x>@everyone |", "[redacted]"]],
        }
    ]
    result = markdown(report)
    assert (
        "security-sensitive" in result
        and "<details><summary>" in result
        and "<details open>" not in result
        and "| Field | Before | After |" in result
        and "<img" not in result
        and "@everyone" not in result
    )
    report["changes"][0]["fields"][0][1] = "x" * 70_000
    result = markdown(report)
    assert len(result.encode()) < 60_000 and "exceed" in result


def test_context(monkeypatch, tmp_path):
    from manifest_diff.publish import context

    data = Service().pr
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": data, "number": 7}))
    for k, v in {
        "GITHUB_EVENT_PATH": str(event),
        "GITHUB_REPOSITORY": CTX["repo"],
        "GITHUB_EVENT_NAME": "pull_request_target",
        "GITHUB_RUN_ID": "12",
        "GITHUB_RUN_ATTEMPT": "1",
    }.items():
        monkeypatch.setenv(k, v)
    assert context() == CTX


def test_envelope_version_one_rejected():
    raw, digest = pack({"version": 1, "context": CTX, "report": REPORT})
    with pytest.raises(ValueError):
        unpack(raw, digest, CTX)


@pytest.mark.parametrize(
    "entry",
    [["security"] + [""] * 9, ["other"] + [""] * 10],
)
def test_malformed_risk_entry_rejected(entry):
    with pytest.raises(ValueError):
        validate({**REPORT, "risks": [entry]})


@pytest.mark.parametrize("omitted", [None, -1, 10_000_001, True, 1.0, "0"])
def test_risks_omitted_is_a_bounded_int(omitted):
    report = {k: v for k, v in REPORT.items() if k != "risks_omitted"}
    if omitted is not None:
        report["risks_omitted"] = omitted
    with pytest.raises(ValueError):
        validate(report)
    validate({**REPORT, "risks_omitted": 10_000_000})


class FakeGh:
    """Stands in for subprocess.run: each call pops an outcome (bytes or an exception)."""

    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd[cmd.index("--method") + 1])
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return subprocess.CompletedProcess(cmd, 0, outcome, b"")


def http_error(status, detail="private response text"):
    return subprocess.CalledProcessError(1, ["gh"], stderr=f"gh: {detail} (HTTP {status})".encode())


@pytest.fixture
def no_wait(monkeypatch):
    monkeypatch.setattr(publish_module.time, "sleep", lambda _: None)


def test_api_retries_transient_failures(monkeypatch, no_wait):
    gh = FakeGh(http_error(502), subprocess.TimeoutExpired(["gh"], 90), b'{"ok": true}')
    monkeypatch.setattr(publish_module.subprocess, "run", gh)
    assert api("repos/x/y") == {"ok": True}
    assert gh.calls == ["GET", "GET", "GET"]


@pytest.mark.parametrize("status", [403, 404, 422])
def test_api_does_not_retry_client_errors(monkeypatch, no_wait, status):
    gh = FakeGh(http_error(status))
    monkeypatch.setattr(publish_module.subprocess, "run", gh)
    with pytest.raises(ApiError) as caught:
        api("repos/x/y")
    assert gh.calls == ["GET"] and caught.value.status == status


def test_api_never_repeats_a_post(monkeypatch, no_wait):
    gh = FakeGh(http_error(502))
    monkeypatch.setattr(publish_module.subprocess, "run", gh)
    with pytest.raises(ApiError) as caught:
        api("repos/x/y/issues/7/comments", "POST", {"body": "x"})
    assert gh.calls == ["POST"] and caught.value.retryable


def test_api_gives_up_after_three_attempts(monkeypatch, no_wait):
    gh = FakeGh(http_error(503), http_error(503), http_error(503))
    monkeypatch.setattr(publish_module.subprocess, "run", gh)
    with pytest.raises(ApiError):
        api("repos/x/y")
    assert len(gh.calls) == 3


class LostResponse(Service):
    """The POST reaches GitHub but its response is lost, or GitHub rejects it once."""

    def __init__(self, created):
        super().__init__()
        self.created, self.failed = created, False

    def __call__(self, path, method="GET", body=None, binary=False):
        if method == "POST" and not self.failed:
            self.failed = True
            if self.created:
                super().__call__(path, method, body, binary)
            raise ApiError("POST", 502)
        return super().__call__(path, method, body, binary)


def test_lost_post_response_is_not_reposted(no_wait):
    service = LostResponse(created=True)
    publish(CTX, 9, service)
    owned = [c for c in service.comments if c["user"]["id"] == BOT_ID]
    assert service.writes == ["POST"] and len(owned) == 1


def test_failed_post_is_retried_once(no_wait):
    service = LostResponse(created=False)
    publish(CTX, 9, service)
    owned = [c for c in service.comments if c["user"]["id"] == BOT_ID]
    assert service.writes == ["POST"] and len(owned) == 1 and service.failed


def test_failure_message_names_the_status_but_not_the_response(monkeypatch, capsys):
    monkeypatch.setenv("ARTIFACT_ID", "9")
    monkeypatch.setattr(publish_module, "context", lambda: CTX)

    def failing(ctx, artifact_id):
        raise ApiError("POST", 502)

    monkeypatch.setattr(publish_module, "publish", failing)
    assert publish_module.main() == 1
    err = capsys.readouterr().err
    assert "GitHub API POST failed with HTTP 502" in err
    assert "private response text" not in err
