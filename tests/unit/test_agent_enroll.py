import httpx
import pytest

from frp_jump.agent import enroll
from frp_jump.agent.state import load


def _payload(**overrides) -> dict:
    base = dict(
        device_id="dev-1",
        device_name="wb01",
        api_token="apitok",
        cert_pem="cert",
        key_pem="key",
        ca_cert_pem="ca",
        server_addr="relay.example.com",
        server_port=7000,
    )
    base.update(overrides)
    return base


def test_enroll_success_saves_state(tmp_path, monkeypatch) -> None:
    payload = _payload()

    def fake_post(url, *, json, timeout):
        assert url == "https://ctl.example.com/api/agent/enroll"
        assert json == {"token": "tok123", "requested_name": None}
        return httpx.Response(200, json=payload, request=httpx.Request("POST", url))

    monkeypatch.setattr(enroll.httpx, "post", fake_post)
    state = enroll.enroll(
        control_url="https://ctl.example.com/", token="tok123", data_dir=tmp_path
    )

    assert state.device_id == "dev-1"
    assert state.device_name == "wb01"
    assert state.control_url == "https://ctl.example.com"
    assert state.relay_addr == "relay.example.com"
    assert state.relay_port == 7000
    assert state.api_token == "apitok"

    reloaded = load(tmp_path)
    assert reloaded == state


def test_enroll_passes_requested_name_through(tmp_path, monkeypatch) -> None:
    payload = _payload()

    def fake_post(url, *, json, timeout):
        assert json == {"token": "tok123", "requested_name": "wb01"}
        return httpx.Response(200, json=payload, request=httpx.Request("POST", url))

    monkeypatch.setattr(enroll.httpx, "post", fake_post)
    enroll.enroll(
        control_url="https://ctl.example.com",
        token="tok123",
        data_dir=tmp_path,
        requested_name="wb01",
    )


def test_enroll_raises_on_non_200(monkeypatch, tmp_path) -> None:
    def fake_post(url, *, json, timeout):
        return httpx.Response(400, text="bad token", request=httpx.Request("POST", url))

    monkeypatch.setattr(enroll.httpx, "post", fake_post)
    with pytest.raises(enroll.EnrollError):
        enroll.enroll(control_url="https://ctl.example.com", token="tok123", data_dir=tmp_path)


def test_enroll_raises_on_connection_error(monkeypatch, tmp_path) -> None:
    def fake_post(url, *, json, timeout):
        raise httpx.ConnectError("refused", request=httpx.Request("POST", url))

    monkeypatch.setattr(enroll.httpx, "post", fake_post)
    with pytest.raises(enroll.EnrollError):
        enroll.enroll(control_url="https://ctl.example.com", token="tok123", data_dir=tmp_path)


# --- enroll by key (enroll-v2) ---------------------------------------------


def _key(tmp_path):
    import subprocess

    key = tmp_path / "id"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    return key, key.with_suffix(".pub").read_text()


def test_enroll_by_key_refuses_a_server_without_enroll_v2(tmp_path, monkeypatch) -> None:
    """Such a server takes the bare-nonce signature, the one another server
    can relay; this client does not produce it."""
    key, public = _key(tmp_path)
    posts = []

    def fake_get(url, *, timeout):
        return httpx.Response(200, json={"protocol_version": 1}, request=httpx.Request("GET", url))

    monkeypatch.setattr(enroll.httpx, "get", fake_get)
    monkeypatch.setattr(enroll.httpx, "post", lambda url, **kw: posts.append(url))

    with pytest.raises(enroll.EnrollError, match="too old to enroll by key"):
        enroll.enroll_by_key(
            control_url="https://ctl.example.com",
            identity_path=key,
            public_key=public,
            name="wb01",
            data_dir=tmp_path,
        )
    assert posts == []


def test_enroll_by_key_signs_for_the_host_it_dialled(tmp_path, monkeypatch) -> None:
    import base64

    from frp_jump.common import ssh_signing

    key, public = _key(tmp_path)
    nonce = b"n" * 32
    sent = {}

    def fake_get(url, *, timeout):
        assert url.endswith("/api/agent/version")
        return httpx.Response(
            200, json={"features": ["enroll-v2"]}, request=httpx.Request("GET", url)
        )

    def fake_post(url, *, json, timeout):
        if url.endswith("/enroll/challenge"):
            body = {"challenge_id": "c1", "challenge": base64.b64encode(nonce).decode()}
        else:
            sent.update(json)
            body = _payload()
        return httpx.Response(200, json=body, request=httpx.Request("POST", url))

    monkeypatch.setattr(enroll.httpx, "get", fake_get)
    monkeypatch.setattr(enroll.httpx, "post", fake_post)

    enroll.enroll_by_key(
        control_url="https://CTL.Example.com.",
        identity_path=key,
        public_key=public,
        name="wb01",
        data_dir=tmp_path,
    )

    assert sent["server_name"] == "ctl.example.com"
    signature = base64.b64decode(sent["signature"])
    message = ssh_signing.enroll_message("ctl.example.com", nonce)
    assert ssh_signing.verify(public, message, signature, namespace=ssh_signing.ENROLL_NAMESPACE)
    assert not ssh_signing.verify(public, nonce, signature)
