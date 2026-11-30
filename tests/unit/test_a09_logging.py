from collections.abc import Callable

import httpx
import pytest

from sentinel.checks import a09_logging as a09
from sentinel.engine.registry import Context


def test_log_silence_oracle_positive_and_negative() -> None:
    response = httpx.Response(401, request=httpx.Request("GET", "http://x.test/"))
    assert a09.log_silence([response], {}) is not None
    assert a09.log_silence([], {}) is None


def test_probes_one_per_class_with_markers(make_context: Callable[..., Context]) -> None:
    ctx = make_context(lambda r: httpx.Response(200), log_source="svc")
    out = a09.probes(ctx, "MARK")
    assert [cls for cls, _ in out] == ["injection", "access-denial", "auth-failure"]
    paths = [r.path for _, r in out]
    assert any("MARKinj" in p for p in paths) and any("MARKauth" in p for p in paths)


def test_probes_skip_auth_without_login(make_context: Callable[..., Context]) -> None:
    ctx = make_context(
        lambda r: httpx.Response(200),
        login_path=None,
        register_path=None,
        self_register=False,
        log_source="svc",
    )
    assert "auth-failure" not in [cls for cls, _ in a09.probes(ctx, "M")]


def test_log_signal_reports_untraced_classes(
    make_context: Callable[..., Context], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(a09, "SETTLE_SECONDS", 0)
    monkeypatch.setattr(a09, "_logs", lambda service, since: "")  # the app logs nothing
    ctx = make_context(lambda r: httpx.Response(401), log_source="svc")
    cands = list(a09.log_signal(ctx))
    assert len(cands) == 1
    assert cands[0].location.route == "(log-signal)"
    assert "injection" in cands[0].signal and "auth-failure" in cands[0].signal
    # The stored replay recipe holds no concrete marker.
    assert all("{{random}}" in r.path for r in cands[0].recipe.requests)
    # The log gap is judged outside HTTP, so the replay alone can never call it fixed.
    assert cands[0].recipe.replay_limit


def test_log_signal_silent_when_every_class_is_logged(
    make_context: Callable[..., Context], monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))  # each probe's marker is in its URL
        return httpx.Response(401)

    monkeypatch.setattr(a09, "SETTLE_SECONDS", 0)
    monkeypatch.setattr(a09, "_logs", lambda service, since: "\n".join(seen))
    ctx = make_context(handler, log_source="svc")
    assert list(a09.log_signal(ctx)) == []
    assert ctx.notes and "left a trace" in ctx.notes[0]


def test_log_signal_raises_without_log_source(make_context: Callable[..., Context]) -> None:
    ctx = make_context(lambda r: httpx.Response(200), log_source=None)
    with pytest.raises(a09.LogAccessError):
        list(a09.log_signal(ctx))


def test_log_signal_raises_when_no_container(
    make_context: Callable[..., Context], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(a09, "SETTLE_SECONDS", 0)
    monkeypatch.setattr(a09, "_containers", lambda service: [])
    ctx = make_context(lambda r: httpx.Response(200), log_source="svc")
    with pytest.raises(a09.LogAccessError):
        list(a09.log_signal(ctx))
