"""Steps 3 and 4: hide secrets, then turn each message into a pattern.

redact()      replaces private data with labels. It runs on every piece of
              text that could leave this server, before anything else.
to_template() replaces the details that change from line to line (numbers,
              ids, addresses) so that repeats of one problem become identical.
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Optional, Tuple

# ---- Step 3: secrets and personal data ---------------------------------------

EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
# "Bearer <anything>", or "Basic <anything>" when it follows "Authorization".
# ("Basic" alone is too common a word to match on its own.)
BEARER_RE = re.compile(
    r"\b(Bearer|Authorization\"?\s*[=:]\s*\"?Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.I)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
# password=hunter2, api_key: abc123, "secret": "..." and similar
KEY_VALUE_SECRET_RE = re.compile(
    r"\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)"
    r"(\"?\s*[=:]\s*\"?)[^\s\"',;&]+", re.I)
# user:password@host inside a connection URL
URL_CREDENTIALS_RE = re.compile(r"(\w+://)[^\s/:@]+:[^\s/@]+@")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _is_private_ip(ip: str) -> bool:
    """Internal addresses (10.x, 192.168.x, 172.16-31.x, 127.x) identify our
    own servers, not people. They are useful evidence, so they are kept."""
    parts = ip.split(".")
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    return a in (10, 127) or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31)


def redact(text: str, counts: Optional[Counter] = None) -> str:
    """Replace secrets and personal data with labels.

    If a Counter is passed, it records how many of each kind were hidden, so
    the page can show "79 tokens and 129 emails hidden"."""
    if counts is None:
        counts = Counter()

    def sub(pattern, replacement, label, s):
        s, n = pattern.subn(replacement, s)
        if n:
            counts[label] += n
        return s

    text = sub(URL_CREDENTIALS_RE, r"\1<CREDENTIALS>@", "credentials", text)
    text = sub(BEARER_RE, r"\1 <TOKEN>", "token", text)
    text = sub(JWT_RE, "<TOKEN>", "token", text)
    text = sub(AWS_KEY_RE, "<AWS_KEY>", "cloud_key", text)
    text = sub(KEY_VALUE_SECRET_RE, r"\1\2<SECRET>", "secret", text)
    text = sub(EMAIL_RE, "<EMAIL>", "email", text)

    def ip_replacement(match):
        ip = match.group(0)
        if _is_private_ip(ip):
            return ip
        counts["ip_address"] += 1
        return "<IP>"

    return IPV4_RE.sub(ip_replacement, text)


# ---- Step 4: patterns --------------------------------------------------------

IP_PORT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
# request_id=req-c8d0005e, conn_id=7001, pid=4121
ID_FIELD_RE = re.compile(r"\b((?:\w+_)?id|pid)=[^\s,;)]+", re.I)
REQ_ID_RE = re.compile(r"\breq-[0-9a-f]+\b", re.I)
HEX_LITERAL_RE = re.compile(r"\b0x[0-9a-f]+\b", re.I)
# A hex string such as a commit hash: 7+ characters with a digit AND a letter.
HEX_RE = re.compile(r"\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,}\b")
# A number that is not part of a word or a version: "30s" and "pid 4121" are
# replaced, "v2.4.1" and "p95" are left alone.
NUMBER_RE = re.compile(r"(?<![A-Za-z_.\d])\d+(?:\.\d+)?")
SPACES_RE = re.compile(r"\s+")
# An HTTP status code is a number, but it carries meaning: 502 and 404 are
# different problems. It is kept when the words around it show what it is.
STATUS_BEFORE_RE = re.compile(r"(?:HTTP|status|code|returned|responded)[ =:]+$", re.I)
STATUS_AFTER_RE = re.compile(
    r"^ (?:response|error|Bad Gateway|Gateway Timeout|Service Unavailable|"
    r"Internal Server Error|Not Found)\b", re.I)


def _mask_number(match) -> str:
    number = match.group(0)
    if len(number) == 3 and number[0] in "12345":
        text = match.string
        if (STATUS_BEFORE_RE.search(text[:match.start()])
                or STATUS_AFTER_RE.match(text[match.end():])):
            return number
    return "<NUM>"


def to_template(message: str) -> str:
    """'db timeout after 30s request_id=req-c8d0005e'
       -> 'db timeout after <NUM>s request_id=<ID>'"""
    t = IP_PORT_RE.sub("<IP>", message)
    t = UUID_RE.sub("<UUID>", t)
    t = ID_FIELD_RE.sub(r"\1=<ID>", t)
    t = REQ_ID_RE.sub("<ID>", t)
    t = HEX_LITERAL_RE.sub("<HEX>", t)
    t = HEX_RE.sub("<HEX>", t)
    t = NUMBER_RE.sub(_mask_number, t)
    return SPACES_RE.sub(" ", t).strip()


def redact_and_template(message: str, counts: Optional[Counter] = None) -> Tuple[str, str]:
    """Returns (safe message, pattern). The pattern is built from the safe
    message, so a secret can never end up inside a pattern."""
    safe = redact(message, counts)
    return safe, to_template(safe)
