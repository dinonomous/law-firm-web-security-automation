import pytest

from sentinel.safety.scope import OutOfScope, origin, require

ALLOWED = {("http", "localhost", 3000)}


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:3000/",
        "http://localhost:3000/rest/user/login?x=1",
        "http://LOCALHOST:3000/",  # hostnames are case-insensitive; httpx lowercases them
    ],
)
def test_in_scope(url: str) -> None:
    require(url, ALLOWED)


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:5432/",  # other port, same host
        "http://localhost/",  # default port 80
        "https://localhost:3000/",  # other scheme
        "http://localhost:3000@evil.example/",  # userinfo trick: real host is evil.example
        "http://user:pw@localhost:3000/",  # any userinfo is refused
        "http://localhost.:3000/",  # trailing-dot FQDN
        "http://127.0.0.1:3000/",  # same machine, different name
        "http://2130706433:3000/",  # decimal IPv4
        "http://0x7f000001:3000/",  # hex IPv4
        "http://0177.0.0.1:3000/",  # octal IPv4
        "http://127.1:3000/",  # short-form IPv4
        "http://[::1]:3000/",  # IPv6 loopback
        "http://localhost:3000.evil.example/",
        "http://evil.example/?next=http://localhost:3000/",
        "ftp://localhost:3000/",
        "file:///etc/passwd",
    ],
)
def test_out_of_scope(url: str) -> None:
    with pytest.raises(OutOfScope):
        require(url, ALLOWED)


def test_origin_fills_default_port() -> None:
    assert origin("https://example.test/") == ("https", "example.test", 443)
