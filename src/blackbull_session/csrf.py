"""CSRF protection for routes using HTML forms and signed-cookie sessions."""
import secrets

from blackbull import Response


def csrf_token(conn) -> str:
    """Return this session's token for a hidden form field named csrf."""
    session = conn.state["session"]
    token = session.get("csrf")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["csrf"] = token
    return token


async def protect_form(conn, receive, send, call_next):
    if conn.method not in ("GET", "HEAD", "OPTIONS"):
        expected = conn.state["session"].get("csrf")
        if not expected or not secrets.compare_digest(
            expected.encode(), (await conn.form()).get("csrf", "").encode()
        ):
            await send(Response("Invalid form token", status=403))
            return
    await call_next(conn, receive, send)
