import pytest
from fastapi.testclient import TestClient

from frp_jump.common.pki import CertificateAuthority
from frp_jump.common.settings import Settings
from frp_jump.server.app import create_app
from frp_jump.server.db import make_engine

CHALLENGE = "/api/agent/enroll/challenge"
LIMIT = 4096


@pytest.fixture
def client(tmp_path):
    settings = Settings(
        data_dir=tmp_path,
        relay_public_addr="relay.example.com",
        api_max_body_bytes=LIMIT,
    )
    app = create_app(
        settings=settings, engine=make_engine(":memory:"), ca=CertificateAuthority.bootstrap("t")
    )
    return TestClient(app)


def _body(size: int) -> bytes:
    return b'{"public_key":"' + b"A" * (size - 17) + b'"}'


def test_a_body_under_the_cap_reaches_the_route(client) -> None:
    resp = client.post(
        CHALLENGE, content=_body(LIMIT), headers={"content-type": "application/json"}
    )
    # the route's own answer: the body was read and the key parsed
    assert resp.status_code == 400
    assert resp.json() == {"detail": "malformed public key"}


def test_a_declared_length_over_the_cap_is_refused_unread(client) -> None:
    resp = client.post(
        CHALLENGE, content=_body(LIMIT + 1), headers={"content-type": "application/json"}
    )
    assert resp.status_code == 413
    assert resp.json() == {"detail": f"request body over {LIMIT} bytes"}


def test_a_chunked_body_over_the_cap_is_cut_off(client) -> None:
    def chunks():
        for _ in range(64):
            yield b"A" * 1024

    resp = client.post(CHALLENGE, content=chunks(), headers={"content-type": "application/json"})
    assert resp.status_code == 413
    assert resp.json() == {"detail": f"request body over {LIMIT} bytes"}


def test_the_default_cap_is_one_mebibyte(tmp_path) -> None:
    assert Settings(data_dir=tmp_path).api_max_body_bytes == 1024 * 1024
