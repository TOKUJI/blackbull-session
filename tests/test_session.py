"""Smoke tests for ``blackbull_session.SessionExtension``.

These exercise the extension contract (init_app, app.extensions
registration, collision check) and a round-trip of the cookie wire
format.  Full middleware coverage lives in the BlackBull repo's
integration suite while the deprecation shim is still in place; it
will be ported here once the shim is removed.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from blackbull import BlackBull
from blackbull_session import SessionExtension


SECRET = b'unit-test-secret-not-for-production-use'


def test_extension_key_is_session():
    assert SessionExtension.extension_key == 'session'


def test_missing_secret_raises(monkeypatch):
    monkeypatch.delenv('BB_SESSION_SECRET', raising=False)
    with pytest.raises(RuntimeError, match='requires a secret'):
        SessionExtension()


def test_invalid_samesite_raises():
    with pytest.raises(ValueError, match='samesite must be'):
        SessionExtension(secret=SECRET, samesite='wrong')


def test_deferred_init_app_registers_under_session_key():
    app = BlackBull()
    ext = SessionExtension(secret=SECRET)
    assert 'session' not in app.extensions
    ext.init_app(app)
    assert app.extensions['session'] is ext


def test_eager_construction_registers_at_init():
    app = BlackBull()
    ext = SessionExtension(app, secret=SECRET)
    assert app.extensions['session'] is ext


def test_second_init_app_on_same_instance_is_idempotent():
    app = BlackBull()
    ext = SessionExtension(app, secret=SECRET)
    # Calling init_app twice on the *same* instance should not raise —
    # it's the same registration.
    ext.init_app(app)
    assert app.extensions['session'] is ext


def test_collision_with_different_instance_raises():
    app = BlackBull()
    SessionExtension(app, secret=SECRET)
    second = SessionExtension(secret=SECRET)
    with pytest.raises(RuntimeError, match=r"app.extensions\['session'\]"):
        second.init_app(app)


def test_cookie_roundtrip_signed_payload():
    """Encode then decode — values survive the wire format."""
    ext = SessionExtension(secret=SECRET)
    cookie = ext._encode({'user': 'alice', 'count': 3})
    decoded = ext._decode(cookie)
    assert decoded == {'user': 'alice', 'count': 3}


def test_cookie_with_tampered_payload_returns_empty():
    """Bit-flipped payload → empty dict (signature check fails)."""
    ext = SessionExtension(secret=SECRET)
    cookie = ext._encode({'user': 'alice'})
    # Flip a byte in the payload portion.
    payload, dot, mac = cookie.partition(b'.')
    tampered = payload[:-1] + bytes([payload[-1] ^ 0x01]) + dot + mac
    assert ext._decode(tampered) == {}


def test_cookie_with_wrong_secret_returns_empty():
    """Different secret → empty dict."""
    a = SessionExtension(secret=SECRET)
    b = SessionExtension(secret=b'a-different-secret-also-not-for-prod')
    cookie = a._encode({'user': 'alice'})
    assert b._decode(cookie) == {}


def test_max_age_expires_old_payload():
    """A payload older than max_age is rejected."""
    ext = SessionExtension(secret=SECRET, max_age=1)
    cookie = ext._encode({'user': 'alice'})
    # Wait briefly past max_age.
    import time as _time
    _time.sleep(1.1)
    assert ext._decode(cookie) == {}


def test_set_cookie_attributes_include_secure_httponly_samesite():
    ext = SessionExtension(secret=SECRET)
    cookie = ext._make_cookie({'a': 1})
    assert b'Secure' in cookie
    assert b'HttpOnly' in cookie
    assert b'SameSite=Lax' in cookie
    assert b'Path=/' in cookie


def test_secure_false_omits_secure_flag():
    ext = SessionExtension(secret=SECRET, secure=False)
    cookie = ext._make_cookie({'a': 1})
    assert b'Secure' not in cookie


def test_empty_session_emits_deletion_cookie():
    ext = SessionExtension(secret=SECRET)
    cookie = ext._make_cookie({})
    assert b'Max-Age=0' in cookie


# ---------------------------------------------------------------------------
# Middleware behaviour — native Connection + ASGI dict lanes
# (native-ization, Sprint 92: the H1 path carries NativeResponse; Sprint 93
# extended the native seam to H2, so both HTTP lanes carry NativeResponse and
# only the external-ASGI / raw-scope drives keep dicts.  Both shapes must get
# the Set-Cookie.)
# ---------------------------------------------------------------------------

def _conn(path='/', method='GET', http_version='1.1', headers=None):
    from blackbull.connection import Connection
    from blackbull.headers import Headers
    return Connection(type='http', http_version=http_version, method=method,
                      scheme='http', path=path, raw_path=path.encode(),
                      query_string=b'', root_path='',
                      headers=Headers(headers or [(b'host', b'localhost')]),
                      client=('127.0.0.1', 5), server=('localhost', 80),
                      extensions={})


async def _drive(app, conn):
    sent = []

    async def receive():
        return {'type': 'http.request', 'body': b'', 'more_body': False}

    async def send(ev):
        sent.append(ev)

    await app(conn, receive, send)
    return sent


def _set_cookie_of(start):
    """Read ``set-cookie`` off a NativeResponse header arm or a start dict.
    Returns ``None`` when absent (a header-arm ``get`` yields the empty
    default, normalised to None here)."""
    if hasattr(start, 'header'):          # NativeResponse header arm
        v = start.header.get(b'set-cookie')
        return v or None
    for k, v in start.get('headers', []):
        if k.lower() == b'set-cookie':
            return v
    return None


@pytest.mark.asyncio
async def test_native_path_sets_cookie_on_header_arm():
    """H1 native path: a modified session lands Set-Cookie on the native
    header arm, and the handler reads the session via ``conn.state``."""
    app = BlackBull()
    SessionExtension(app, secret=SECRET, secure=False)

    @app.route(path='/set')
    async def set_session(conn):
        conn.state['session']['user'] = 'alice'
        return b'set'

    sent = await _drive(app, _conn('/set'))
    start = next(e for e in sent
                 if hasattr(e, 'header') and e.header is not None)
    cookie = _set_cookie_of(start)
    assert cookie is not None and b'session=' in cookie
    # the native header arm is a single NativeResponse carrying the body too
    assert any(hasattr(e, 'body') and e.body == b'set' for e in sent)


@pytest.mark.asyncio
async def test_native_path_unmodified_sends_no_cookie():
    """Read-only handlers must not emit Set-Cookie (cache-friendly)."""
    app = BlackBull()
    SessionExtension(app, secret=SECRET, secure=False)

    @app.route(path='/read')
    async def read_session(conn):
        _ = conn.state['session'].get('user')   # read only
        return b'ok'

    sent = await _drive(app, _conn('/read'))
    start = next(e for e in sent
                 if hasattr(e, 'header') and e.header is not None)
    assert _set_cookie_of(start) is None


@pytest.mark.asyncio
async def test_h2_path_sets_cookie_on_native_header_arm():
    """H2 lane is native since BlackBull Sprint 93 (HTTP2Sender native arm):
    a modified session lands Set-Cookie on the NativeResponse header arm —
    the sender consumes the object directly, no dict lane needed."""
    app = BlackBull()
    SessionExtension(app, secret=SECRET, secure=False)

    @app.route(path='/set')
    async def set_session(conn):
        conn.state['session']['user'] = 'alice'
        return b'set'

    sent = await _drive(app, _conn('/set', http_version='2'))
    start = next(e for e in sent
                 if hasattr(e, 'header') and e.header is not None)
    assert _set_cookie_of(start) is not None


@pytest.mark.asyncio
async def test_raw_scope_dict_drive_stores_session_on_dict():
    """Direct drive with a raw ASGI scope dict (no Connection): the session
    is exposed via ``scope['session']`` and the start dict gets the cookie."""
    from blackbull_session import SessionExtension as SE
    ext = SE(secret=SECRET, secure=False)
    scope = {'type': 'http', 'method': 'GET', 'headers': []}
    sent = []

    async def receive():
        return {'type': 'http.request', 'body': b'', 'more_body': False}

    async def send(ev):
        sent.append(ev)

    async def call_next(scope, receive, send):
        scope['session']['hits'] = scope['session'].get('hits', 0) + 1
        await send({'type': 'http.response.start', 'status': 200,
                    'headers': []})
        await send({'type': 'http.response.body', 'body': b'ok',
                    'more_body': False})

    await ext(scope, receive, send, call_next)
    assert scope['session']['hits'] == 1
    # The @as_middleware normalisation defaults to the native contract, so
    # the forwarded events are NativeResponse (header arm carries the cookie).
    start = next(e for e in sent
                 if hasattr(e, 'header') and e.header is not None)
    assert _set_cookie_of(start) is not None


@pytest.mark.asyncio
async def test_testclient_roundtrip_set_then_read():
    """End-to-end: set a session value, then read it back on the next
    request via the cookie (TestClient full stack)."""
    from blackbull.testing import TestClient
    app = BlackBull()
    SessionExtension(app, secret=SECRET, secure=False)

    @app.route(path='/set')
    async def set_session(conn):
        conn.state['session']['user'] = 'alice'
        return b'set'

    @app.route(path='/whoami')
    async def whoami(conn):
        return conn.state['session'].get('user', b'anon')

    with TestClient(app) as client:
        r1 = client.get('/set')
        assert r1.status_code == 200
        assert 'session' in r1.cookies
        r2 = client.get('/whoami')
        assert r2.status_code == 200
        assert r2.text == 'alice'


@pytest.mark.asyncio
async def test_push_request_headers_are_preserved_when_session_changes():
    from blackbull.native import NativeResponse
    if not hasattr(NativeResponse, 'push'):
        pytest.skip('native server push unavailable on this BlackBull version')

    app = BlackBull()
    SessionExtension(app, secret=SECRET)

    @app.route(path='/')
    async def index(conn, receive, send):
        conn.state['session']['user'] = 'alice'
        await send(NativeResponse(push='/style.css', header=[(b'accept', b'text/css')]))
        await send(NativeResponse.complete(200, [], b'ok'))

    push, response = await _drive(app, _conn(http_version='2'))
    assert list(push.header) == [(b'accept', b'text/css')]
    assert _set_cookie_of(response)



def test_readme_example_preserves_session_between_requests(monkeypatch):
    from blackbull.testing import TestClient

    readme = Path(__file__).resolve().parents[1] / "README.md"
    usage = readme.read_text(encoding="utf-8").split("## Use", 1)[1]
    example = usage.split("```python\n", 1)[1].split("```", 1)[0]
    monkeypatch.setenv("BB_SESSION_SECRET", SECRET.decode())
    namespace = {"__name__": "readme_example"}
    exec(compile(example, str(readme), "exec"), namespace)

    with TestClient(namespace["app"], base_url="https://testserver") as client:
        assert client.get("/").text == "Visits: 1"
        assert client.get("/").text == "Visits: 2"
