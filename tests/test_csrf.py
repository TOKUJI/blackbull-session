from blackbull import BlackBull
from blackbull.testing import TestClient
from blackbull_session import SessionExtension, csrf_token, protect_form


def test_form_protection():
    app = BlackBull()
    SessionExtension(app, secret=b"local-test-secret")
    routes = app.group(middlewares=[protect_form])
    saved = []

    @routes.route(path="/")
    async def form(conn):
        return csrf_token(conn)

    @routes.route(methods="POST", path="/")
    async def save(conn):
        saved.append((await conn.form())["value"])
        return "ok"

    with TestClient(app, base_url="https://testserver") as client:
        token = client.get("/").text
        assert client.get("/").text == token
        with TestClient(app, base_url="https://testserver") as other:
            foreign = other.get("/").text
        for fields in ({}, {"csrf": "incorrect"}, {"csrf": "不一致"}, {"csrf": foreign}):
            assert client.post("/", data={"value": "invalid", **fields}).status_code == 403
        assert saved == []
        assert client.post("/", data={"csrf": token, "value": "valid"}).status_code == 200
        assert saved == ["valid"]
