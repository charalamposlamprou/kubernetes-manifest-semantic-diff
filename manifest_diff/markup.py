"""Safe text for GitHub Markdown. Uses only the standard library."""

import json


def escape(value):
    # Encode Markdown, HTML, pipes, mentions, bidi controls and line breaks.
    return "".join(
        c if c.isascii() and (c.isalnum() or c in " ._/-") else f"&#{ord(c)};" for c in value
    )


def code(value):
    return "<code>" + escape(value) + "</code>"


def literal(value):
    # Keep untrusted values on one visible line, including in legacy field-only reports.
    out = []
    for c in value:
        if not c.isprintable():
            out.append(ascii(c)[1:-1])
        elif c in "<>@":
            out.append(f"\\u{ord(c):04x}")
        else:
            out.append(c)
    return "".join(out)


def clip(text, limit):
    # Keep the head and the tail, where image tags and digests differ.
    if len(text) <= limit:
        return text
    return text[: limit // 2] + "…" + text[len(text) - (limit - limit // 2 - 1) :]


def plain(display, limit=80):
    # A JSON display string as readable text: string quotes dropped, long values clipped.
    try:
        value = json.loads(display)
    except ValueError:
        value = None
    return clip(value if isinstance(value, str) else display, limit)


def shown(display, limit=80):
    # A field value for the summary table: "removed" for an absent value, otherwise encoded.
    return "removed" if display == "∅" else escape(literal(plain(display, limit)))


def inline(value, limit):
    # Untrusted text inside <code>, with the same encoding as table values.
    return "<code>" + escape(literal(clip(value, limit))) + "</code>"
