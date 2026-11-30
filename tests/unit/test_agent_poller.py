import base64
import logging
import socket
import subprocess

import httpx
import pytest

from frp_jump.agent import poller
from frp_jump.agent.state import AgentState, Profile, load
from frp_jump.common.device_display import DeviceIcon

_PORT_RANGE = range(40000, 40010)


@pytest.fixture(autouse=True)
def _no_real_kind_detection(monkeypatch):
    """run_forever detects the device kind at start; never read the real /sys here."""
    monkeypatch.setattr(poller, "detect_kind", lambda: DeviceIcon.SBC)


def _state(**overrides) -> AgentState:
    base = dict(
        device_id="dev-1",
        device_name="wb01",
        control_url="https://ctl.example.com",
        relay_addr="relay.example.com",
        relay_port=7000,
        api_token="tok",
        cert_pem="cert",
        key_pem="key",
        ca_cert_pem="ca",
        local_ports={},
    )
    base.update(overrides)
    return AgentState(**base)


class FakeDriver:
    def __init__(self) -> None:
        self.applied = []
        self.disable_p2p_calls = []
        self.relay_grants_calls = []

    def apply(self, desired, *, disable_p2p=False, relay_grants=frozenset()) -> None:
        self.applied.append(desired)
        self.disable_p2p_calls.append(disable_p2p)
        self.relay_grants_calls.append(frozenset(relay_grants))

    def status(self):
        raise NotImplementedError

    def stop(self) -> None:
        pass


def test_send_heartbeat_posts_to_control_url_with_bearer_auth(monkeypatch) -> None:
    state = _state()
    captured = {}

    def fake_post(url, *, json, headers, timeout):
        captured.update(url=url, json=json, headers=headers)
        return httpx.Response(204, request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    poller.send_heartbeat(state, agent_version="1.0")

    assert captured["url"] == "https://ctl.example.com/api/agent/heartbeat"
    assert captured["headers"]["Authorization"] == "Bearer tok"
    assert captured["json"] == {"agent_version": "1.0"}


def test_send_heartbeat_includes_kind_when_known(monkeypatch) -> None:
    captured = {}

    def fake_post(url, *, json, headers, timeout):
        captured.update(json=json)
        return httpx.Response(204, request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    poller.send_heartbeat(_state(), agent_version="1.0", kind=DeviceIcon.WIRENBOARD)

    assert captured["json"] == {"agent_version": "1.0", "kind": "wirenboard"}


def test_heartbeat_with_kind_is_accepted_by_an_old_server(monkeypatch) -> None:
    """A 0.3.x server's HeartbeatRequest has no ``kind``; pydantic's default
    extra="ignore" must drop it rather than answer 422."""
    from fastapi import FastAPI, status
    from fastapi.testclient import TestClient
    from pydantic import BaseModel

    class OldHeartbeatRequest(BaseModel):  # verbatim from v0.3.9 server/api.py
        agent_version: str | None = None

    received = []
    app = FastAPI()

    @app.post("/api/agent/heartbeat", status_code=status.HTTP_204_NO_CONTENT)
    def heartbeat(body: OldHeartbeatRequest) -> None:
        received.append(body)

    test_client = TestClient(app)

    def fake_post(url, *, json, headers, timeout):
        return test_client.post("/api/agent/heartbeat", json=json, headers=headers)

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    poller.send_heartbeat(_state(), agent_version="0.4.0", kind=DeviceIcon.SBC)

    assert received == [OldHeartbeatRequest(agent_version="0.4.0")]


def test_send_heartbeat_raises_sync_error_on_non_204(monkeypatch) -> None:
    state = _state()

    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(401, text="nope", request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    with pytest.raises(poller.SyncError):
        poller.send_heartbeat(state)


def test_fetch_desired_state_returns_parsed_json(monkeypatch) -> None:
    state = _state()
    payload = {"exposed": [], "consumed": [], "protocol_version": poller.PROTOCOL_VERSION}

    def fake_get(url, *, headers, timeout):
        return httpx.Response(200, json=payload, request=httpx.Request("GET", url))

    monkeypatch.setattr(poller.httpx, "get", fake_get)
    assert poller.fetch_desired_state(state) == payload


def test_fetch_desired_state_raises_on_a_protocol_mismatch(monkeypatch) -> None:
    state = _state()

    def fake_get(url, *, headers, timeout):
        payload = {"exposed": [], "consumed": [], "protocol_version": poller.PROTOCOL_VERSION + 1}
        return httpx.Response(200, json=payload, request=httpx.Request("GET", url))

    monkeypatch.setattr(poller.httpx, "get", fake_get)
    with pytest.raises(poller.ProtocolMismatchError):
        poller.fetch_desired_state(state)


def test_fetch_desired_state_tolerates_a_missing_protocol_version(monkeypatch) -> None:
    """A server that predates this field entirely (added in 0.3.3) is not
    the same as a confirmed mismatch -- treating "unknown" as "different"
    would hard-block every sync cycle forever against any server that
    simply hasn't been upgraded yet, which is the opposite of the goal:
    an old server and a new client (or vice versa) should keep working
    together on whatever they both already understand."""
    state = _state()

    def fake_get(url, *, headers, timeout):
        return httpx.Response(
            200, json={"exposed": [], "consumed": []}, request=httpx.Request("GET", url)
        )

    monkeypatch.setattr(poller.httpx, "get", fake_get)
    poller.fetch_desired_state(state)


def test_fetch_desired_state_raises_on_an_explicit_protocol_mismatch(monkeypatch) -> None:
    """An explicitly-reported, different version number is a confirmed
    mismatch, unlike a merely-absent field -- this must still block."""
    state = _state()

    def fake_get(url, *, headers, timeout):
        return httpx.Response(
            200,
            json={"exposed": [], "consumed": [], "protocol_version": 999},
            request=httpx.Request("GET", url),
        )

    monkeypatch.setattr(poller.httpx, "get", fake_get)
    with pytest.raises(poller.ProtocolMismatchError):
        poller.fetch_desired_state(state)


def test_fetch_server_version_returns_parsed_json(monkeypatch) -> None:
    state = _state()
    payload = {"protocol_version": 1, "package_version": "0.3.3"}

    def fake_get(url, *, timeout):
        assert url == "https://ctl.example.com/api/agent/version"
        return httpx.Response(200, json=payload, request=httpx.Request("GET", url))

    monkeypatch.setattr(poller.httpx, "get", fake_get)
    assert poller.fetch_server_version(state) == payload


def test_fetch_server_version_raises_sync_error_on_failure(monkeypatch) -> None:
    state = _state()

    def fake_get(url, *, timeout):
        return httpx.Response(500, text="boom", request=httpx.Request("GET", url))

    monkeypatch.setattr(poller.httpx, "get", fake_get)
    with pytest.raises(poller.SyncError):
        poller.fetch_server_version(state)


def test_fetch_desired_state_raises_sync_error_on_failure(monkeypatch) -> None:
    state = _state()

    def fake_get(url, *, headers, timeout):
        return httpx.Response(500, text="boom", request=httpx.Request("GET", url))

    monkeypatch.setattr(poller.httpx, "get", fake_get)
    with pytest.raises(poller.SyncError):
        poller.fetch_desired_state(state)


def test_fetch_desired_state_raises_sync_error_on_transport_failure(monkeypatch) -> None:
    """A connection error (DNS failure, refused, timeout) is a different exception
    tree than an HTTP error response -- must also become SyncError, not propagate
    raw and kill the agent loop."""
    state = _state()

    def fake_get(url, *, headers, timeout):
        raise httpx.ConnectError("refused", request=httpx.Request("GET", url))

    monkeypatch.setattr(poller.httpx, "get", fake_get)
    with pytest.raises(poller.SyncError):
        poller.fetch_desired_state(state)


def test_send_heartbeat_raises_sync_error_on_transport_failure(monkeypatch) -> None:
    state = _state()

    def fake_post(url, *, json, headers, timeout):
        raise httpx.ConnectTimeout("timed out", request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    with pytest.raises(poller.SyncError):
        poller.send_heartbeat(state)


def test_build_desired_state_maps_exposed_and_consumed(tmp_path) -> None:
    state = _state()
    remote = {
        "exposed": [
            {"grant_id": "g1", "secret": "s1", "service_name": "wb01-ssh", "target_port": 22}
        ],
        "consumed": [
            {
                "grant_id": "g2",
                "secret": "s2",
                "service_name": "other-ssh",
                "protocol": "ssh",
                "exposer_device_name": "wb02",
            }
        ],
    }
    desired = poller.build_desired_state(state, remote, data_dir=tmp_path, port_range=_PORT_RANGE)

    assert desired.device_id == "dev-1"
    assert desired.server_addr == "relay.example.com"
    assert desired.server_port == 7000
    assert len(desired.exposed) == 1
    assert desired.exposed[0].grant_id == "g1"
    assert desired.exposed[0].local_port == 22
    assert len(desired.consumed) == 1
    assert desired.consumed[0].grant_id == "g2"
    assert desired.consumed[0].local_bind_port in _PORT_RANGE


def test_build_desired_state_allocates_a_stable_persisted_port(tmp_path) -> None:
    state = _state()
    remote = {
        "exposed": [],
        "consumed": [
            {
                "grant_id": "g2",
                "secret": "s2",
                "service_name": "x",
                "protocol": "ssh",
                "exposer_device_name": "wb02",
            }
        ],
    }
    poller.build_desired_state(state, remote, data_dir=tmp_path, port_range=_PORT_RANGE)
    first_port = state.local_ports["g2"]

    reloaded = load(tmp_path)
    assert reloaded.local_ports["g2"] == first_port

    desired_again = poller.build_desired_state(
        state, remote, data_dir=tmp_path, port_range=_PORT_RANGE
    )
    assert desired_again.consumed[0].local_bind_port == first_port


def test_build_desired_state_gives_distinct_ports_to_distinct_grants_in_one_call(
    tmp_path,
) -> None:
    state = _state()
    remote = {
        "exposed": [],
        "consumed": [
            {"grant_id": "g1", "secret": "s1", "service_name": "a", "protocol": "ssh",
             "exposer_device_name": "wb01"},
            {"grant_id": "g2", "secret": "s2", "service_name": "b", "protocol": "ssh",
             "exposer_device_name": "wb02"},
        ],
    }
    desired = poller.build_desired_state(state, remote, data_dir=tmp_path, port_range=_PORT_RANGE)
    ports = {c.local_bind_port for c in desired.consumed}
    assert len(ports) == 2


def test_build_desired_state_raises_when_port_range_exhausted(tmp_path) -> None:
    state = _state()
    tiny_range = range(50000, 50000)  # empty range
    remote = {
        "exposed": [],
        "consumed": [
            {"grant_id": "g1", "secret": "s1", "service_name": "a", "protocol": "ssh",
             "exposer_device_name": "wb01"},
        ],
    }
    with pytest.raises(poller.SyncError):
        poller.build_desired_state(state, remote, data_dir=tmp_path, port_range=tiny_range)


def test_build_desired_state_reclaims_ports_for_grants_no_longer_present(tmp_path) -> None:
    state = _state(local_ports={"gone": 40005})
    remote = {"exposed": [], "consumed": []}
    poller.build_desired_state(state, remote, data_dir=tmp_path, port_range=_PORT_RANGE)
    assert state.local_ports == {}
    reloaded = load(tmp_path)
    assert reloaded.local_ports == {}


def _bind_a_port_in_range(port_range: range) -> socket.socket:
    """A hardcoded port in `_PORT_RANGE` can collide with a real
    frp-jump-client daemon actually running on the same machine (e.g.
    this project's own dev box, mid-session, with real grants) -- find
    whichever one in the range is actually free right now and bind it."""
    for port in port_range:
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            blocker.bind(("127.0.0.1", port))
            return blocker
        except OSError:
            blocker.close()
    raise RuntimeError(f"no free port in {port_range} to bind for this test")


def test_build_desired_state_revalidates_and_reallocates_when_persisted_port_is_taken(
    tmp_path,
) -> None:
    blocker = _bind_a_port_in_range(_PORT_RANGE)
    taken_port = blocker.getsockname()[1]
    state = _state(local_ports={"g1": taken_port})
    remote = {
        "exposed": [],
        "consumed": [
            {"grant_id": "g1", "secret": "s1", "service_name": "a", "protocol": "ssh",
             "exposer_device_name": "wb01"},
        ],
    }
    try:
        desired = poller.build_desired_state(
            state, remote, data_dir=tmp_path, port_range=_PORT_RANGE, revalidate=True
        )
        assert desired.consumed[0].local_bind_port != taken_port
        assert state.local_ports["g1"] != taken_port
    finally:
        blocker.close()


def test_build_desired_state_does_not_revalidate_by_default(tmp_path) -> None:
    """Without revalidate=True, an already-allocated port is trusted even if
    something is currently bound to it (e.g. our own already-running frpc) --
    see build_desired_state's docstring for why re-checking every cycle would
    cause the tunnel to restart on every poll."""
    blocker = _bind_a_port_in_range(_PORT_RANGE)
    taken_port = blocker.getsockname()[1]
    state = _state(local_ports={"g1": taken_port})
    remote = {
        "exposed": [],
        "consumed": [
            {"grant_id": "g1", "secret": "s1", "service_name": "a", "protocol": "ssh",
             "exposer_device_name": "wb01"},
        ],
    }
    try:
        desired = poller.build_desired_state(
            state, remote, data_dir=tmp_path, port_range=_PORT_RANGE
        )
        assert desired.consumed[0].local_bind_port == taken_port
    finally:
        blocker.close()


def test_sync_ssh_config_only_includes_ssh_protocol_grants(tmp_path) -> None:
    state = _state(local_ports={"g1": 5000, "g2": 5001})
    remote = {
        "consumed": [
            {
                "grant_id": "g1",
                "service_name": "svc-1-22",
                "protocol": "ssh",
                "exposer_device_name": "wb01",
                "target_port": 22,
            },
            {
                "grant_id": "g2",
                "service_name": "svc-1-80",
                "protocol": "http",
                "exposer_device_name": "wb01",
                "target_port": 80,
            },
        ]
    }
    ssh_config_path = tmp_path / "ssh_config_real"
    poller.sync_ssh_config(state, remote, data_dir=tmp_path, ssh_config_path=ssh_config_path)

    managed_text = (tmp_path / "ssh_config").read_text()
    assert "Host wb01" in managed_text
    assert "svc-1-80" not in managed_text
    assert "Include" in ssh_config_path.read_text()


def test_sync_ssh_config_uses_the_local_profile_name_when_one_exists(tmp_path) -> None:
    state = _state(
        local_ports={"g1": 5000},
        profiles={"my-wb01": Profile(device_name="wb01", target_port=22)},
    )
    remote = {
        "consumed": [
            {
                "grant_id": "g1",
                "service_name": "svc-1-22",
                "protocol": "ssh",
                "exposer_device_name": "wb01",
                "target_port": 22,
            }
        ]
    }
    ssh_config_path = tmp_path / "ssh_config_real"
    poller.sync_ssh_config(state, remote, data_dir=tmp_path, ssh_config_path=ssh_config_path)

    managed_text = (tmp_path / "ssh_config").read_text()
    assert "Host my-wb01" in managed_text


def test_log_grant_changes_logs_once_then_stays_quiet_on_repeat(monkeypatch, caplog) -> None:
    """frpc's own log level is turned down to "warn" specifically so this
    is what shows up in the journal instead -- but only when something
    actually changed, not every poll cycle (default every 2s)."""
    monkeypatch.setattr(poller, "_last_logged_grants", {})
    remote = {
        "exposed": [{"target_port": 22}],
        "consumed": [{"exposer_device_name": "wb02", "target_port": 8080}],
    }
    caplog.set_level(logging.INFO, logger="frp_jump.agent.poller")

    poller._log_grant_changes("dev-log-test-1", remote)
    poller._log_grant_changes("dev-log-test-1", remote)

    assert len(caplog.records) == 1
    assert "22" in caplog.text
    assert "wb02:8080" in caplog.text


def test_log_grant_changes_logs_again_when_the_set_changes(monkeypatch, caplog) -> None:
    monkeypatch.setattr(poller, "_last_logged_grants", {})
    caplog.set_level(logging.INFO, logger="frp_jump.agent.poller")

    poller._log_grant_changes("dev-log-test-2", {"exposed": [{"target_port": 22}], "consumed": []})
    poller._log_grant_changes(
        "dev-log-test-2", {"exposed": [{"target_port": 22}, {"target_port": 80}], "consumed": []}
    )

    assert len(caplog.records) == 2


def test_sync_once_runs_the_full_cycle(tmp_path, monkeypatch) -> None:
    state = _state()
    driver = FakeDriver()

    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(204, request=httpx.Request("POST", url))

    def fake_get(url, *, headers, timeout):
        return httpx.Response(
            200,
            json={"exposed": [], "consumed": [], "protocol_version": poller.PROTOCOL_VERSION},
            request=httpx.Request("GET", url),
        )

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    monkeypatch.setattr(poller.httpx, "get", fake_get)

    ssh_config_path = tmp_path / "ssh_config_real"
    desired = poller.sync_once(
        state, driver, data_dir=tmp_path, ssh_config_path=ssh_config_path, port_range=_PORT_RANGE
    )

    assert len(driver.applied) == 1
    assert driver.applied[0] is desired


def test_sync_once_propagates_heartbeat_failure_without_applying(tmp_path, monkeypatch) -> None:
    state = _state()
    driver = FakeDriver()

    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(401, text="nope", request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    ssh_config_path = tmp_path / "ssh_config_real"

    with pytest.raises(poller.SyncError):
        poller.sync_once(
            state,
            driver,
            data_dir=tmp_path,
            ssh_config_path=ssh_config_path,
            port_range=_PORT_RANGE,
        )
    assert driver.applied == []


def test_run_forever_survives_an_unexpected_exception_and_keeps_looping(
    tmp_path, monkeypatch
) -> None:
    """A bug in sync_once (or a transport error, or anything else) must not kill
    the daemon -- it should log and retry next cycle, forever, by design."""
    state = _state()
    driver = FakeDriver()
    calls = {"n": 0}

    def boom(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] >= 3:
            raise SystemExit("stop the test")
        raise RuntimeError("simulated bug unrelated to networking")

    monkeypatch.setattr(poller, "sync_once", boom)
    monkeypatch.setattr(poller.time, "sleep", lambda _seconds: None)

    with pytest.raises(SystemExit):
        poller.run_forever(
            state,
            driver,
            data_dir=tmp_path,
            ssh_config_path=tmp_path / "ssh_config_real",
            poll_interval_seconds=0,
            port_range=_PORT_RANGE,
        )
    assert calls["n"] == 3


def test_run_forever_only_revalidates_ports_on_the_first_successful_cycle(
    tmp_path, monkeypatch
) -> None:
    state = _state()
    driver = FakeDriver()
    seen_revalidate: list[bool] = []

    def fake_sync_once(*args, revalidate_ports=False, **kwargs):
        seen_revalidate.append(revalidate_ports)
        if len(seen_revalidate) >= 3:
            raise SystemExit("stop the test")

    monkeypatch.setattr(poller, "sync_once", fake_sync_once)
    monkeypatch.setattr(poller.time, "sleep", lambda _seconds: None)

    with pytest.raises(SystemExit):
        poller.run_forever(
            state,
            driver,
            data_dir=tmp_path,
            ssh_config_path=tmp_path / "ssh_config_real",
            poll_interval_seconds=0,
            port_range=_PORT_RANGE,
        )
    assert seen_revalidate == [True, False, False]


def test_run_forever_detects_the_kind_once_and_sends_it_every_cycle(
    tmp_path, monkeypatch
) -> None:
    state = _state()
    detections = []
    sent_kinds = []

    def fake_detect_kind():
        detections.append(1)
        return DeviceIcon.LAPTOP

    def fake_post(url, *, json, headers, timeout):
        sent_kinds.append(json.get("kind"))
        if len(sent_kinds) >= 3:
            raise SystemExit("stop the test")
        return httpx.Response(204, request=httpx.Request("POST", url))

    def fake_get(url, *, headers, timeout):
        return httpx.Response(
            200,
            json={"exposed": [], "consumed": [], "protocol_version": poller.PROTOCOL_VERSION},
            request=httpx.Request("GET", url),
        )

    monkeypatch.setattr(poller, "detect_kind", fake_detect_kind)
    monkeypatch.setattr(poller.httpx, "post", fake_post)
    monkeypatch.setattr(poller.httpx, "get", fake_get)
    monkeypatch.setattr(poller.time, "sleep", lambda _seconds: None)

    with pytest.raises(SystemExit):
        poller.run_forever(
            state,
            FakeDriver(),
            data_dir=tmp_path,
            ssh_config_path=tmp_path / "ssh_config_real",
            poll_interval_seconds=0,
            port_range=_PORT_RANGE,
        )
    assert len(detections) == 1
    assert sent_kinds == ["laptop", "laptop", "laptop"]


def test_add_device_posts_and_returns_the_issued_token(monkeypatch) -> None:
    state = _state()
    captured = {}

    def fake_post(url, *, json, headers, timeout):
        captured.update(url=url, json=json)
        payload = {
            "token": "tok",
            "device_name_hint": "laptop",
            "expires_at": "2030-01-01T00:00:00",
        }
        return httpx.Response(200, json=payload, request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    result = poller.add_device(state, device_name_hint="laptop")

    assert captured["url"] == "https://ctl.example.com/api/agent/devices/enroll-tokens"
    assert captured["json"] == {"device_name_hint": "laptop"}
    assert result["token"] == "tok"


def test_add_device_raises_sync_error_on_failure(monkeypatch) -> None:
    state = _state()

    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(400, text="nope", request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    with pytest.raises(poller.SyncError):
        poller.add_device(state)


def test_list_devices_returns_parsed_json(monkeypatch) -> None:
    state = _state()
    payload = [{"name": "wb01", "enrolled_at": "x", "last_seen_at": None, "enabled": True}]

    def fake_get(url, *, headers, timeout):
        assert url == "https://ctl.example.com/api/agent/devices"
        return httpx.Response(200, json=payload, request=httpx.Request("GET", url))

    monkeypatch.setattr(poller.httpx, "get", fake_get)
    assert poller.list_devices(state) == payload


def test_delete_device_posts_to_the_named_device(monkeypatch) -> None:
    state = _state()
    captured = {}

    def fake_post(url, *, headers, timeout):
        captured["url"] = url
        return httpx.Response(204, request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    poller.delete_device(state, "laptop")
    assert captured["url"] == "https://ctl.example.com/api/agent/devices/laptop/delete"


def test_delete_device_raises_sync_error_on_failure(monkeypatch) -> None:
    state = _state()

    def fake_post(url, *, headers, timeout):
        return httpx.Response(404, text="nope", request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    with pytest.raises(poller.SyncError):
        poller.delete_device(state, "laptop")


def test_connect_posts_device_port_and_protocol(monkeypatch) -> None:
    from frp_jump.driver.base import ServiceProtocol

    state = _state()
    captured = {}

    def fake_post(url, *, json, headers, timeout):
        captured.update(url=url, json=json)
        return httpx.Response(
            200,
            json={
                "grant_id": "g1",
                "exposer_device_name": "wb01",
                "target_port": 22,
                "protocol": "ssh",
            },
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    result = poller.connect(
        state, device_name="wb01", target_port=22, protocol=ServiceProtocol.SSH
    )

    assert captured["url"] == "https://ctl.example.com/api/agent/connect"
    assert captured["json"] == {"device_name": "wb01", "target_port": 22, "protocol": "ssh"}
    assert result["grant_id"] == "g1"


def test_connect_raises_sync_error_when_target_is_not_owned(monkeypatch) -> None:
    from frp_jump.driver.base import ServiceProtocol

    state = _state()

    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(404, text="no such device", request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    with pytest.raises(poller.SyncError):
        poller.connect(state, device_name="wb01", target_port=22, protocol=ServiceProtocol.SSH)


def test_disconnect_posts_device_and_port(monkeypatch) -> None:
    state = _state()
    captured = {}

    def fake_post(url, *, json, headers, timeout):
        captured.update(url=url, json=json)
        return httpx.Response(204, request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    poller.disconnect(state, device_name="wb01", target_port=22)

    assert captured["url"] == "https://ctl.example.com/api/agent/disconnect"
    assert captured["json"] == {
        "device_name": "wb01",
        "target_port": 22,
        "consumer_device_name": None,
    }


def test_disconnect_passes_through_consumer_device_name(monkeypatch) -> None:
    state = _state()
    captured = {}

    def fake_post(url, *, json, headers, timeout):
        captured.update(url=url, json=json)
        return httpx.Response(204, request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    poller.disconnect(state, device_name="wb01", target_port=22, consumer_device_name="phone")

    assert captured["json"] == {
        "device_name": "wb01",
        "target_port": 22,
        "consumer_device_name": "phone",
    }


def test_disconnect_raises_sync_error_when_not_connected(monkeypatch) -> None:
    state = _state()

    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(404, text="not connected", request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    with pytest.raises(poller.SyncError):
        poller.disconnect(state, device_name="wb01", target_port=22)


def test_sync_ssh_config_deduplicates_a_colliding_alias(tmp_path, caplog) -> None:
    """A `connect --as <name>` profile that happens to match another
    grant's fallback (the exposing device's own name) must not produce two
    ambiguous `Host <name>` blocks."""
    state = _state(
        local_ports={"g1": 5000, "g2": 5001},
        profiles={"wb01": Profile(device_name="wb02", target_port=22)},
    )
    remote = {
        "consumed": [
            {
                "grant_id": "g1",
                "service_name": "svc-1-22",
                "protocol": "ssh",
                "exposer_device_name": "wb01",
                "target_port": 22,
            },
            {
                "grant_id": "g2",
                "service_name": "svc-2-22",
                "protocol": "ssh",
                "exposer_device_name": "wb02",
                "target_port": 22,
            },
        ]
    }
    ssh_config_path = tmp_path / "ssh_config_real"
    poller.sync_ssh_config(state, remote, data_dir=tmp_path, ssh_config_path=ssh_config_path)

    managed_text = (tmp_path / "ssh_config").read_text()
    assert managed_text.count("Host wb01") == 1
    assert "Port 5000" in managed_text
    assert "Port 5001" not in managed_text


def test_delete_device_url_encodes_the_device_name(monkeypatch) -> None:
    """device_name is arbitrary CLI input, not a server-validated name --
    must not be interpolated into the URL path unescaped (path traversal /
    query-string injection)."""
    state = _state()
    captured = {}

    def fake_post(url, *, headers, timeout):
        captured["url"] = url
        return httpx.Response(204, request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    poller.delete_device(state, "../../etc/passwd")

    assert "../" not in captured["url"]
    assert captured["url"].startswith("https://ctl.example.com/api/agent/devices/")


def test_disconnect_raises_not_connected_error_on_404(monkeypatch) -> None:
    state = _state()

    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(404, text="not connected", request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    with pytest.raises(poller.NotConnectedError):
        poller.disconnect(state, device_name="wb01", target_port=22)


def test_sync_once_does_not_clobber_a_profile_added_by_a_concurrent_cli_command(
    tmp_path, monkeypatch
) -> None:
    """Reproduces a real bug found on live hardware: `run` loads state.json
    once at startup and keeps it in memory; a separate `client connect`
    invocation (a different process) writes a new profile to state.json
    while `run` is already looping. The next cycle that has anything else
    to persist (here: a newly-allocated local port) must not silently
    revert that profile back to what it was when `run` started."""
    from frp_jump.agent.state import save as save_state

    state = _state()
    save_state(tmp_path, state)  # what's on disk when `run` "started"

    # A separate `client connect` process writes a profile after that.
    on_disk = load(tmp_path)
    on_disk.profiles = {"wb01": Profile(device_name="wb01", target_port=22)}
    save_state(tmp_path, on_disk)

    driver = FakeDriver()

    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(204, request=httpx.Request("POST", url))

    def fake_get(url, *, headers, timeout):
        remote = {
            "exposed": [],
            "consumed": [
                {
                    "grant_id": "g1",
                    "secret": "s1",
                    "service_name": "svc-1-22",
                    "protocol": "ssh",
                    "exposer_device_name": "wb01",
                    "target_port": 22,
                }
            ],
            "protocol_version": poller.PROTOCOL_VERSION,
        }
        return httpx.Response(200, json=remote, request=httpx.Request("GET", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    monkeypatch.setattr(poller.httpx, "get", fake_get)

    ssh_config_path = tmp_path / "ssh_config_real"
    poller.sync_once(
        state, driver, data_dir=tmp_path, ssh_config_path=ssh_config_path, port_range=_PORT_RANGE
    )

    reloaded = load(tmp_path)
    assert reloaded.profiles == {"wb01": Profile(device_name="wb01", target_port=22)}


def test_sync_once_does_not_clobber_a_local_port_pinned_by_a_concurrent_cli_command(
    tmp_path, monkeypatch
) -> None:
    """Reproduces a real bug: `connect --local-port N` writes the pin
    straight to disk from a separate one-shot process, but a `run` daemon
    already looping had no entry for that brand-new grant in its own
    in-memory `local_ports` -- so it allocated a fresh port and
    immediately saved right over the pin, the same class of bug as the
    profile-clobbering one above, just for a different field."""
    from frp_jump.agent.state import save as save_state

    state = _state()
    save_state(tmp_path, state)  # what's on disk when `run` "started"

    # A separate `client connect --local-port 2222` process pins a port
    # for a grant the daemon doesn't know about yet.
    on_disk = load(tmp_path)
    on_disk.local_ports = {"g1": 2222}
    save_state(tmp_path, on_disk)

    driver = FakeDriver()

    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(204, request=httpx.Request("POST", url))

    def fake_get(url, *, headers, timeout):
        remote = {
            "exposed": [],
            "consumed": [
                {
                    "grant_id": "g1",
                    "secret": "s1",
                    "service_name": "svc-1-22",
                    "protocol": "ssh",
                    "exposer_device_name": "wb01",
                    "target_port": 22,
                }
            ],
            "protocol_version": poller.PROTOCOL_VERSION,
        }
        return httpx.Response(200, json=remote, request=httpx.Request("GET", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    monkeypatch.setattr(poller.httpx, "get", fake_get)

    ssh_config_path = tmp_path / "ssh_config_real"
    poller.sync_once(
        state, driver, data_dir=tmp_path, ssh_config_path=ssh_config_path, port_range=_PORT_RANGE
    )

    reloaded = load(tmp_path)
    assert reloaded.local_ports["g1"] == 2222
    assert driver.applied[-1].consumed[0].local_bind_port == 2222


def test_sync_once_picks_up_p2p_disabled_by_a_concurrent_cli_command(tmp_path, monkeypatch) -> None:
    """Regression test: `run` used to read `disable_p2p` only once, at
    driver-construction time -- a separate `client set-p2p disabled`
    process writing state.json while `run` was already looping had no
    effect until the daemon was restarted, despite `set-p2p --help`
    promising the next poll cycle picks it up (same class of bug as the
    profile/local_port clobbering above, just the other direction: a
    write this loop fails to *read* instead of one it clobbers)."""
    from frp_jump.agent.state import save as save_state

    state = _state()
    save_state(tmp_path, state)  # what's on disk when `run` "started"

    # A separate `client set-p2p disabled` process flips it after that.
    on_disk = load(tmp_path)
    on_disk.disable_p2p = True
    save_state(tmp_path, on_disk)

    driver = FakeDriver()

    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(204, request=httpx.Request("POST", url))

    def fake_get(url, *, headers, timeout):
        remote = {"exposed": [], "consumed": [], "protocol_version": poller.PROTOCOL_VERSION}
        return httpx.Response(200, json=remote, request=httpx.Request("GET", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    monkeypatch.setattr(poller.httpx, "get", fake_get)

    ssh_config_path = tmp_path / "ssh_config_real"
    poller.sync_once(
        state, driver, data_dir=tmp_path, ssh_config_path=ssh_config_path, port_range=_PORT_RANGE
    )

    assert driver.disable_p2p_calls == [True]


def _consumed_ssh_and_tcp(monkeypatch) -> None:
    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(204, request=httpx.Request("POST", url))

    def fake_get(url, *, headers, timeout):
        consumed = [
            {
                "grant_id": grant_id,
                "secret": "s",
                "protocol": protocol,
                "exposer_device_name": "wb01",
                "target_port": port,
            }
            for grant_id, protocol, port in (("g1", "ssh", 22), ("g2", "tcp", 80))
        ]
        remote = {"exposed": [], "consumed": consumed, "protocol_version": poller.PROTOCOL_VERSION}
        return httpx.Response(200, json=remote, request=httpx.Request("GET", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    monkeypatch.setattr(poller.httpx, "get", fake_get)


def test_sync_once_relays_a_stalled_ssh_grant_in_the_same_cycle(tmp_path, monkeypatch) -> None:
    from frp_jump.agent.p2p_watch import P2PWatch

    _consumed_ssh_and_tcp(monkeypatch)
    state = _state(local_ports={"g1": 40000, "g2": 40001})
    probed = []

    def probe(port):
        probed.append(port)
        return False

    now = [0.0]
    watch = P2PWatch(probe=probe, clock=lambda: now[0])
    now[0] += 3600  # past the first probe's delay

    driver = FakeDriver()
    poller.sync_once(
        state,
        driver,
        data_dir=tmp_path,
        ssh_config_path=tmp_path / "ssh_config_real",
        port_range=_PORT_RANGE,
        p2p_watch=watch,
    )

    assert probed == [40000]  # the tcp grant has no banner to wait for
    assert driver.relay_grants_calls == [frozenset(), frozenset({"g1"})]


def test_sync_once_does_not_probe_while_p2p_is_disabled(tmp_path, monkeypatch) -> None:
    from frp_jump.agent.p2p_watch import P2PWatch
    from frp_jump.agent.state import save as save_state

    _consumed_ssh_and_tcp(monkeypatch)
    state = _state(local_ports={"g1": 40000, "g2": 40001}, disable_p2p=True)
    save_state(tmp_path, state)

    def probe(port):
        raise AssertionError("probed with p2p disabled")

    driver = FakeDriver()
    poller.sync_once(
        state,
        driver,
        data_dir=tmp_path,
        ssh_config_path=tmp_path / "ssh_config_real",
        port_range=_PORT_RANGE,
        p2p_watch=P2PWatch(probe=probe),
    )

    assert driver.relay_grants_calls == [frozenset()]


def test_disable_device_posts_to_the_disable_endpoint(monkeypatch) -> None:
    state = _state()
    captured = {}

    def fake_post(url, *, headers, timeout):
        captured["url"] = url
        return httpx.Response(204, request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    poller.disable_device(state, "laptop")
    assert captured["url"] == "https://ctl.example.com/api/agent/devices/laptop/disable"


def test_enable_device_posts_to_the_enable_endpoint(monkeypatch) -> None:
    state = _state()
    captured = {}

    def fake_post(url, *, headers, timeout):
        captured["url"] = url
        return httpx.Response(204, request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    poller.enable_device(state, "laptop")
    assert captured["url"] == "https://ctl.example.com/api/agent/devices/laptop/enable"


def test_disable_device_raises_sync_error_on_failure(monkeypatch) -> None:
    state = _state()

    def fake_post(url, *, headers, timeout):
        return httpx.Response(404, text="nope", request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    with pytest.raises(poller.SyncError):
        poller.disable_device(state, "laptop")


def _make_keypair(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    key_path = tmp_path / "id"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path)],
        check=True,
        capture_output=True,
    )
    return key_path, key_path.with_suffix(".pub").read_text()


def _fake_challenge_response(url: str) -> httpx.Response:
    challenge = base64.b64encode(b"nonce-bytes").decode("ascii")
    return httpx.Response(
        200,
        json={"challenge_id": "chal-1", "challenge": challenge},
        request=httpx.Request("POST", url),
    )


def test_set_key_signs_the_challenge_with_both_keys_and_posts_both_signatures(
    monkeypatch, tmp_path
) -> None:
    from frp_jump.common import ssh_signing

    key_path, public_key = _make_keypair(tmp_path)
    current_key_path, current_public_key = _make_keypair(tmp_path / "current")
    state = _state()
    calls = []

    def fake_post(url, *, json, headers, timeout):
        calls.append((url, json))
        if url.endswith("/set-key/challenge"):
            return _fake_challenge_response(url)
        return httpx.Response(204, request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    poller.set_key(state, key_path, public_key, current_identity_path=current_key_path)

    assert calls[0][0] == "https://ctl.example.com/api/agent/users/set-key/challenge"
    assert calls[0][1] == {"public_key": public_key}
    assert calls[1][0] == "https://ctl.example.com/api/agent/users/set-key"
    assert calls[1][1]["challenge_id"] == "chal-1"
    assert "signature" in calls[1][1]
    assert "current_signature" in calls[1][1]
    assert calls[1][1]["signature"] != calls[1][1]["current_signature"]

    # Both keys sign the client-built message naming the new key, under
    # the set-key namespace -- never the server's bare bytes, which is
    # what enrolling signs.
    message = ssh_signing.set_key_message(b"nonce-bytes", ssh_signing.fingerprint(public_key))
    signature = base64.b64decode(calls[1][1]["signature"])
    current_signature = base64.b64decode(calls[1][1]["current_signature"])
    namespace = ssh_signing.SET_KEY_NAMESPACE
    assert ssh_signing.verify(public_key, message, signature, namespace=namespace)
    assert ssh_signing.verify(current_public_key, message, current_signature, namespace=namespace)
    assert not ssh_signing.verify(current_public_key, b"nonce-bytes", current_signature)
    assert not ssh_signing.verify(
        current_public_key, b"nonce-bytes", current_signature, namespace=namespace
    )


def test_set_key_raises_sync_error_when_the_challenge_step_fails(monkeypatch, tmp_path) -> None:
    key_path, public_key = _make_keypair(tmp_path)
    current_key_path, _ = _make_keypair(tmp_path / "current")
    state = _state()

    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(409, text="conflict", request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    with pytest.raises(poller.SyncError):
        poller.set_key(state, key_path, public_key, current_identity_path=current_key_path)


def test_set_key_raises_sync_error_when_the_final_step_fails(monkeypatch, tmp_path) -> None:
    key_path, public_key = _make_keypair(tmp_path)
    current_key_path, _ = _make_keypair(tmp_path / "current")
    state = _state()

    def fake_post(url, *, json, headers, timeout):
        if url.endswith("/set-key/challenge"):
            return _fake_challenge_response(url)
        return httpx.Response(409, text="conflict", request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    with pytest.raises(poller.SyncError):
        poller.set_key(state, key_path, public_key, current_identity_path=current_key_path)


def test_is_bindable_reports_a_free_port_as_bindable() -> None:
    # Let the OS pick an ephemeral port, then release it immediately --
    # a hardcoded port in frp-jump's own default agent_local_port_range
    # can collide with a real frp-jump-client daemon actually running on
    # the same machine (e.g. this project's own dev/test box).
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    assert poller.is_bindable(port) is True


def test_is_bindable_reports_an_in_use_port_as_not_bindable() -> None:
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    port = blocker.getsockname()[1]
    try:
        assert poller.is_bindable(port) is False
    finally:
        blocker.close()


def test_set_device_display_posts_only_the_given_fields(monkeypatch) -> None:
    state = _state()
    captured = {}
    row = {"name": "laptop", "label": None, "icon": "router", "kind": None}

    def fake_post(url, *, json, headers, timeout):
        captured.update(url=url, json=json)
        return httpx.Response(200, json=row, request=httpx.Request("POST", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    result = poller.set_device_display(state, "laptop", {"icon": "router"})

    assert captured["url"] == "https://ctl.example.com/api/agent/devices/laptop/display"
    assert captured["json"] == {"icon": "router"}
    assert result == row


def test_set_device_display_raises_sync_error_with_the_server_reason(monkeypatch) -> None:
    state = _state()

    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(
            400,
            json={"detail": "label contains a line break or control character"},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    with pytest.raises(poller.SyncError, match="line break or control character"):
        poller.set_device_display(state, "laptop", {"label": "a\nb"})


def test_sync_once_keeps_a_profile_and_pin_saved_during_its_server_round_trip(
    tmp_path, monkeypatch
) -> None:
    """Regression: the daemon reloaded state.json *before* asking the
    server. `connect` creates the grant on the server and only then saves
    its profile and `--local-port` pin; a cycle in between saw the new
    grant, allocated a port from the range, and saved over both. Seen in
    the field as `connect beelink:9090 --local-port 9090` reporting 9090
    while the tunnel was actually bound to 40003 and the profile was gone."""
    from frp_jump.agent.state import save as save_state

    state = _state()
    save_state(tmp_path, state)
    driver = FakeDriver()

    def fake_post(url, *, json, headers, timeout):
        return httpx.Response(204, request=httpx.Request("POST", url))

    def fake_get(url, *, headers, timeout):
        # `connect` finishes while the daemon waits for desired-state.
        on_disk = load(tmp_path)
        on_disk.profiles = {"beelink-vm": Profile(device_name="beelink", target_port=9090)}
        on_disk.local_ports = {"g1": 9090}
        save_state(tmp_path, on_disk)
        remote = {
            "exposed": [],
            "consumed": [
                {
                    "grant_id": "g1",
                    "secret": "s1",
                    "service_name": "svc-1-9090",
                    "protocol": "tcp",
                    "exposer_device_name": "beelink",
                    "target_port": 9090,
                }
            ],
            "protocol_version": poller.PROTOCOL_VERSION,
        }
        return httpx.Response(200, json=remote, request=httpx.Request("GET", url))

    monkeypatch.setattr(poller.httpx, "post", fake_post)
    monkeypatch.setattr(poller.httpx, "get", fake_get)

    poller.sync_once(
        state,
        driver,
        data_dir=tmp_path,
        ssh_config_path=tmp_path / "ssh_config_real",
        port_range=_PORT_RANGE,
    )

    reloaded = load(tmp_path)
    assert reloaded.local_ports == {"g1": 9090}
    assert reloaded.profiles == {"beelink-vm": Profile(device_name="beelink", target_port=9090)}
    assert driver.applied[-1].consumed[0].local_bind_port == 9090
