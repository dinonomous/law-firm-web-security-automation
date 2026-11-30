"""Sanitize request/response evidence before it is stored, reported or logged."""

import hashlib
import logging
import re

import httpx
from pydantic import BaseModel

REDACTED = "[REDACTED]"
BODY_LIMIT = 2048

# Every repeat is bounded: unbounded classes go quadratic on 200 KB runs of word characters.
_SENSITIVE_NAME = (
    r"[\w-]{0,32}(?:pass|pwd|secret|token|answer|api[_-]?key|credential|totp|hash)[\w-]{0,32}"
)
_PATTERNS = (
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----", re.S),
        "[REDACTED:pem]",
    ),
    # Signature may be empty (alg=none tokens).
    (re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]*"), "[REDACTED:jwt]"),
    # The last label must be alphabetic, so package specs like express@4.22.1 (A03
    # version evidence) are not mistaken for addresses.
    (
        re.compile(r"[\w.+-]{1,64}@(?:[\w-]{1,63}\.){1,8}[A-Za-z]{2,63}(?![\w-])"),
        "[REDACTED:email]",
    ),
    (re.compile(rf'("{_SENSITIVE_NAME}"\s*:\s*)"(?:[^"\\]|\\.)*"', re.I), rf'\1"{REDACTED}"'),
    (re.compile(rf"\b({_SENSITIVE_NAME}=)[^&\s\"'<>;]+", re.I), rf"\1{REDACTED}"),
)


class Exchange(BaseModel):
    method: str
    url: str
    status: int
    request_headers: list[tuple[str, str]]
    request_body: str
    response_headers: list[tuple[str, str]]
    response_body: str
    response_bytes: int
    response_sha256: str
    truncated: bool


def redact(text: str) -> str:
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def _header(name: str, value: str) -> str:
    match name:
        case "authorization" | "proxy-authorization":
            scheme, _, credential = value.partition(" ")
            return f"{scheme} {REDACTED}" if credential else REDACTED
        case "cookie":
            return "; ".join(f"{c.partition('=')[0].strip()}={REDACTED}" for c in value.split(";"))
        case "set-cookie":
            # Keep the attributes: cookie-flag checks need them as evidence.
            pair, sep, attributes = value.partition(";")
            return f"{pair.partition('=')[0]}={REDACTED}{sep}{attributes}"
        case _:
            return redact(value)


def _headers(headers: httpx.Headers) -> list[tuple[str, str]]:
    return [(k.lower(), _header(k.lower(), v)) for k, v in headers.multi_items()]


def _body(raw: bytes) -> tuple[str, bool]:
    # Redact before truncating so a secret cut at the boundary cannot escape the patterns.
    text = redact(raw.decode("utf-8", errors="replace"))
    return text[:BODY_LIMIT], len(text) > BODY_LIMIT


def capture(response: httpx.Response) -> Exchange:
    request = response.request
    request_body, _ = _body(request.content)
    response_body, truncated = _body(response.content)
    return Exchange(
        method=request.method,
        url=redact(str(request.url)),
        status=response.status_code,
        request_headers=_headers(request.headers),
        request_body=request_body,
        response_headers=_headers(response.headers),
        response_body=response_body,
        response_bytes=len(response.content),
        response_sha256=hashlib.sha256(response.content).hexdigest(),
        truncated=truncated,
    )


def log_filter(record: logging.LogRecord) -> bool:
    """Handler filter: the same sanitizer applied to every log line, third-party ones included."""
    record.msg = redact(record.getMessage())
    record.args = None
    return True
