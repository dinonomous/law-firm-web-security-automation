import hashlib
import json
import logging
import time

import httpx
import pytest

from sentinel.safety.evidence import BODY_LIMIT, capture, log_filter, redact

JWT = (
    "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9."
    "eyJzdGF0dXMiOiJzdWNjZXNzIiwiZGF0YSI6eyJwYXNzd29yZCI6IjAxOTJhIn19."
    "c2lnbmF0dXJlLWJ5dGVz"
)
EMAIL = "alice.partner+mna@client-corp.example"
PASSWORD = "S3cr3t-Hunter2!"
PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxyz\nabc123==\n-----END RSA PRIVATE KEY-----"
)
SECRETS = (JWT, EMAIL, PASSWORD, "MIIEowIBAAKCAQEAxyz", "opaque-session-77", "answer-blue-42")


def _exchange(request_body: bytes, response_body: bytes, **headers: str) -> str:
    request = httpx.Request(
        "POST",
        f"http://portal.test/rest/user/login?token={JWT}&email={EMAIL}",
        headers={
            "Authorization": f"Bearer {JWT}",
            "Cookie": f"token={JWT}; sid=opaque-session-77",
        },
        content=request_body,
    )
    response = httpx.Response(
        200,
        headers=[
            ("Set-Cookie", "token=opaque-session-77; Path=/; HttpOnly"),
            ("Set-Cookie", "lang=en; Path=/"),
            *headers.items(),
        ],
        content=response_body,
        request=request,
    )
    return capture(response).model_dump_json()


def test_nothing_secret_survives_capture() -> None:
    request_body = json.dumps(
        {
            "email": EMAIL,
            "password": PASSWORD,
            "passwordRepeat": PASSWORD,
            "securityAnswer": "answer-blue-42",
        }
    ).encode()
    response_body = json.dumps(
        {
            "authentication": {"token": JWT, "umail": EMAIL},
            "data": {"password": PASSWORD, "totpSecret": "answer-blue-42", "key": PEM},
        }
    ).encode()
    dumped = _exchange(request_body, response_body, Location=f"/next?api_key={PASSWORD}")
    for secret in SECRETS:
        assert secret not in dumped
    # Cookie names and Set-Cookie attributes stay: cookie-flag checks need them.
    assert "sid=[REDACTED]" in dumped
    assert "token=[REDACTED]; Path=/; HttpOnly" in dumped
    assert "Bearer [REDACTED]" in dumped


def test_form_and_query_secrets_redacted() -> None:
    text = redact(f"user=bob&password={PASSWORD}&new_api-key=abc123&page=2")
    assert PASSWORD not in text
    assert "abc123" not in text
    assert "user=bob" in text
    assert "page=2" in text


def test_alg_none_jwt_redacted() -> None:
    assert redact("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.") == "[REDACTED:jwt]"


def test_body_truncated_but_hash_covers_full_body() -> None:
    body = b"A" * (BODY_LIMIT * 3)
    response = httpx.Response(200, content=body, request=httpx.Request("GET", "http://x.test/"))
    exchange = capture(response)
    assert len(exchange.response_body) == BODY_LIMIT
    assert exchange.truncated
    assert exchange.response_bytes == len(body)
    assert exchange.response_sha256 == hashlib.sha256(body).hexdigest()


def test_secret_straddling_truncation_boundary_is_redacted_whole() -> None:
    body = ("x" * (BODY_LIMIT - 20) + JWT).encode()
    response = httpx.Response(200, content=body, request=httpx.Request("GET", "http://x.test/"))
    exchange = capture(response)
    assert "eyJ" not in exchange.response_body
    assert JWT[:30] not in exchange.response_body


def test_log_filter_sanitizes_formatted_message() -> None:
    record = logging.LogRecord(
        "httpx", logging.INFO, __file__, 1, "GET %s for %s", (f"/x?token={JWT}", EMAIL), None
    )
    assert log_filter(record)
    assert record.getMessage() == "GET /x?token=[REDACTED] for [REDACTED:email]"


def test_redaction_stays_linear_on_long_word_runs() -> None:
    # A10 sends a 200 KB value; unbounded patterns made capture take minutes.
    start = time.monotonic()
    redact('{"email":"' + "A" * 200_000 + '"}')
    assert time.monotonic() - start < 2


@pytest.mark.parametrize(
    "text",
    [
        "express@4.22.1",
        "https://cdn.example/npm/jquery@1.12.4/dist/jquery.min.js",
        "@angular/core@17.3.0",
    ],
)
def test_package_specs_are_not_emails(text: str) -> None:
    assert redact(text) == text


@pytest.mark.parametrize("email", ["a.b@firm.example", "x@y.co.uk", "first+tag@sub.firm.law"])
def test_real_emails_redacted(email: str) -> None:
    assert redact(f"contact {email}, thanks") == "contact [REDACTED:email], thanks"
