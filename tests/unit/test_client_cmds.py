from datetime import UTC, datetime
from pathlib import Path

import pytest
from rich.console import Console
from typer.testing import CliRunner

from frp_jump.agent import poller
from frp_jump.agent.state import AgentState, Profile, load, save
from frp_jump.cli import client_cmds

runner = CliRunner()


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("FRP_JUMP_DATA_DIR", str(tmp_path))
    return tmp_path


def _enrolled_state(tmp_path, **overrides) -> AgentState:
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
    )
    base.update(overrides)
    state = AgentState(**base)
    save(tmp_path, state)
    return state


def test_connect_saves_a_local_profile(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(
        poller,
        "connect",
        lambda state, *, device_name, target_port, protocol: {"grant_id": "g1"},
    )
    monkeypatch.setattr(client_cmds, "_wait_for_local_port", lambda data_dir, grant_id: 40001)

    result = runner.invoke(client_cmds.app, ["connect", "wb02:22"])

    assert result.exit_code == 0, result.output
    assert "Connected" in result.output
    assert "40001" in result.output
    reloaded = load(tmp_path)
    assert reloaded.profiles["wb02"] == Profile(device_name="wb02", target_port=22)


def test_connect_auto_disambiguates_a_second_port_on_the_same_device(tmp_path, monkeypatch):
    _enrolled_state(tmp_path, profiles={"wb02": Profile(device_name="wb02", target_port=22)})
    monkeypatch.setattr(
        poller,
        "connect",
        lambda state, *, device_name, target_port, protocol: {"grant_id": "g2"},
    )
    monkeypatch.setattr(client_cmds, "_wait_for_local_port", lambda data_dir, grant_id: 40002)

    result = runner.invoke(client_cmds.app, ["connect", "wb02:8080"])

    assert result.exit_code == 0, result.output
    reloaded = load(tmp_path)
    assert reloaded.profiles["wb02"] == Profile(device_name="wb02", target_port=22)
    assert reloaded.profiles["wb02-8080"] == Profile(device_name="wb02", target_port=8080)


def test_connect_classifies_well_known_ssh_ports_automatically(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    captured = {}

    def fake_connect(state, *, device_name, target_port, protocol):
        captured["protocol"] = protocol
        return {"grant_id": "g1"}

    monkeypatch.setattr(poller, "connect", fake_connect)
    monkeypatch.setattr(client_cmds, "_wait_for_local_port", lambda data_dir, grant_id: 40001)

    result = runner.invoke(client_cmds.app, ["connect", "wb02:22"])

    assert result.exit_code == 0, result.output
    from frp_jump.driver.base import ServiceProtocol

    assert captured["protocol"] == ServiceProtocol.SSH


def test_connect_classifies_other_ports_as_tcp_by_default(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    captured = {}

    def fake_connect(state, *, device_name, target_port, protocol):
        captured["protocol"] = protocol
        return {"grant_id": "g1"}

    monkeypatch.setattr(poller, "connect", fake_connect)
    monkeypatch.setattr(client_cmds, "_wait_for_local_port", lambda data_dir, grant_id: 40001)

    result = runner.invoke(client_cmds.app, ["connect", "wb02:8080"])

    assert result.exit_code == 0, result.output
    from frp_jump.driver.base import ServiceProtocol

    assert captured["protocol"] == ServiceProtocol.TCP


def test_connect_ssh_flag_forces_ssh_classification_for_a_nonstandard_port(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    captured = {}

    def fake_connect(state, *, device_name, target_port, protocol):
        captured["protocol"] = protocol
        return {"grant_id": "g1"}

    monkeypatch.setattr(poller, "connect", fake_connect)
    monkeypatch.setattr(client_cmds, "_wait_for_local_port", lambda data_dir, grant_id: 40001)

    result = runner.invoke(client_cmds.app, ["connect", "wb02:2200", "--ssh"])

    assert result.exit_code == 0, result.output
    from frp_jump.driver.base import ServiceProtocol

    assert captured["protocol"] == ServiceProtocol.SSH


def test_connect_local_port_pins_the_port_in_state(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(
        poller,
        "connect",
        lambda state, *, device_name, target_port, protocol: {"grant_id": "g1"},
    )
    monkeypatch.setattr(poller, "is_bindable", lambda port: True)
    monkeypatch.setattr(client_cmds, "_wait_for_local_port", lambda data_dir, grant_id: 40777)

    result = runner.invoke(client_cmds.app, ["connect", "wb02:22", "--local-port", "40777"])

    assert result.exit_code == 0, result.output
    assert load(tmp_path).local_ports["g1"] == 40777


def test_connect_rejects_a_local_port_already_in_use(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(poller, "connect", lambda *a, **k: pytest.fail("should not be called"))
    monkeypatch.setattr(poller, "is_bindable", lambda port: False)

    result = runner.invoke(client_cmds.app, ["connect", "wb02:22", "--local-port", "40777"])

    assert result.exit_code == 1
    assert "not free" in result.output


def test_connect_shows_a_fallback_message_when_no_local_port_appears(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(
        poller, "connect", lambda state, *, device_name, target_port, protocol: {"grant_id": "g1"}
    )
    monkeypatch.setattr(client_cmds, "_wait_for_local_port", lambda data_dir, grant_id: None)

    result = runner.invoke(client_cmds.app, ["connect", "wb02:22"])

    assert result.exit_code == 0, result.output
    assert "no local port yet" in result.output


def test_connect_rejects_a_target_without_a_colon(tmp_path):
    _enrolled_state(tmp_path)
    result = runner.invoke(client_cmds.app, ["connect", "wb02"])
    assert result.exit_code != 0
    assert "no profile named" in result.output
    assert "DEVICE:22" in result.output


def test_connect_rejects_reusing_an_as_name_for_a_different_target(tmp_path, monkeypatch):
    _enrolled_state(tmp_path, profiles={"work": Profile(device_name="wb02", target_port=22)})
    monkeypatch.setattr(poller, "connect", lambda *a, **k: pytest.fail("should not be called"))

    result = runner.invoke(client_cmds.app, ["connect", "wb03:80", "--as", "work"])

    assert result.exit_code == 1
    assert "already used" in result.output


def test_disconnect_tears_down_the_tunnel_but_keeps_the_profile(tmp_path, monkeypatch):
    """Profiles are persistent saved shortcuts, independent of whether the
    tunnel is currently up -- `disconnect` only brings the tunnel down;
    `profiles delete` is the only thing that removes the shortcut itself."""
    _enrolled_state(tmp_path, profiles={"wb02": Profile(device_name="wb02", target_port=22)})
    called = {}

    def fake_disconnect(state, *, device_name, target_port, consumer_device_name=None):
        called.update(
            device_name=device_name, target_port=target_port,
            consumer_device_name=consumer_device_name,
        )

    monkeypatch.setattr(poller, "disconnect", fake_disconnect)

    result = runner.invoke(client_cmds.app, ["disconnect", "wb02"])

    assert result.exit_code == 0, result.output
    assert called == {
        "device_name": "wb02", "target_port": 22, "consumer_device_name": None,
    }
    assert load(tmp_path).profiles == {"wb02": Profile(device_name="wb02", target_port=22)}


def test_disconnect_rejects_an_unknown_profile(tmp_path):
    _enrolled_state(tmp_path)
    result = runner.invoke(client_cmds.app, ["disconnect", "no-such-profile"])
    assert result.exit_code == 1
    assert "no such connection" in result.output


def test_disconnect_accepts_device_port_directly_without_a_profile(tmp_path, monkeypatch):
    """A profile can be missing (lost to the race this release fixes, or
    just never set) -- `disconnect DEVICE:PORT` must still work without one."""
    _enrolled_state(tmp_path)
    called = {}

    def fake_disconnect(state, *, device_name, target_port, consumer_device_name=None):
        called.update(device_name=device_name, target_port=target_port)

    monkeypatch.setattr(poller, "disconnect", fake_disconnect)

    result = runner.invoke(client_cmds.app, ["disconnect", "wb02:22"])

    assert result.exit_code == 0, result.output
    assert called == {"device_name": "wb02", "target_port": 22}


def test_disconnect_from_a_different_device_passes_it_through_and_confirms(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    called = {}

    def fake_disconnect(state, *, device_name, target_port, consumer_device_name=None):
        called.update(
            device_name=device_name, target_port=target_port,
            consumer_device_name=consumer_device_name,
        )

    monkeypatch.setattr(poller, "disconnect", fake_disconnect)

    result = runner.invoke(
        client_cmds.app, ["disconnect", "wb02:22", "--from", "phone"], input="y\n"
    )

    assert result.exit_code == 0, result.output
    assert called == {
        "device_name": "wb02", "target_port": 22, "consumer_device_name": "phone",
    }


def test_disconnect_from_a_different_device_aborts_without_confirmation(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(poller, "disconnect", lambda *a, **k: pytest.fail("should not be called"))

    result = runner.invoke(
        client_cmds.app, ["disconnect", "wb02:22", "--from", "phone"], input="n\n"
    )

    assert result.exit_code == 0


def test_disconnect_from_a_different_device_skips_confirmation_with_yes(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    called = {}
    monkeypatch.setattr(
        poller,
        "disconnect",
        lambda state, *, device_name, target_port, consumer_device_name=None: called.update(
            consumer_device_name=consumer_device_name
        ),
    )

    result = runner.invoke(
        client_cmds.app, ["disconnect", "wb02:22", "--from", "phone", "--yes"]
    )

    assert result.exit_code == 0, result.output
    assert called == {"consumer_device_name": "phone"}


def test_connect_reconnects_by_existing_profile_name(tmp_path, monkeypatch):
    _enrolled_state(tmp_path, profiles={"my-nickname": Profile(device_name="wb02", target_port=22)})
    called = {}

    def fake_connect(state, *, device_name, target_port, protocol):
        called.update(device_name=device_name, target_port=target_port)
        return {"grant_id": "g1"}

    monkeypatch.setattr(poller, "connect", fake_connect)
    monkeypatch.setattr(client_cmds, "_wait_for_local_port", lambda data_dir, grant_id: 40001)

    result = runner.invoke(client_cmds.app, ["connect", "my-nickname"])

    assert result.exit_code == 0, result.output
    assert called == {"device_name": "wb02", "target_port": 22}


def test_connect_rejects_an_unknown_profile_name(tmp_path):
    _enrolled_state(tmp_path)
    result = runner.invoke(client_cmds.app, ["connect", "no-such-profile"])
    assert result.exit_code == 1
    assert "no profile named" in result.output


def test_connect_rejects_as_option_when_reconnecting_by_profile_name(tmp_path):
    _enrolled_state(tmp_path, profiles={"wb02": Profile(device_name="wb02", target_port=22)})
    result = runner.invoke(client_cmds.app, ["connect", "wb02", "--as", "renamed"])
    assert result.exit_code == 1
    assert "only applies when connecting via DEVICE:PORT" in result.output


def test_profiles_list_shows_saved_profiles(tmp_path):
    _enrolled_state(
        tmp_path,
        profiles={
            "wb01": Profile(device_name="wb01", target_port=22),
            "wb01-web": Profile(device_name="wb01", target_port=8080),
        },
    )
    result = runner.invoke(client_cmds.app, ["profiles", "list"])
    assert result.exit_code == 0, result.output
    assert "wb01-web" in result.output
    assert "8080" in result.output


def test_profiles_delete_removes_a_profile(tmp_path):
    _enrolled_state(tmp_path, profiles={"wb02": Profile(device_name="wb02", target_port=22)})
    result = runner.invoke(client_cmds.app, ["profiles", "delete", "wb02"])
    assert result.exit_code == 0, result.output
    assert load(tmp_path).profiles == {}


def test_profiles_delete_rejects_an_unknown_name(tmp_path):
    _enrolled_state(tmp_path)
    result = runner.invoke(client_cmds.app, ["profiles", "delete", "no-such-profile"])
    assert result.exit_code == 1
    assert "no such profile" in result.output


def test_devices_add_token_without_a_name_shows_the_placeholder_flag(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(
        poller,
        "add_device",
        lambda state, *, device_name_hint=None: {"token": "newtok", "device_name_hint": None},
    )

    result = runner.invoke(client_cmds.app, ["devices", "add-token"])

    assert result.exit_code == 0, result.output
    assert "enroll https://ctl.example.com newtok --name <pick-a-name>" in result.output


def test_devices_delete_requires_confirmation_without_yes(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(
        poller, "delete_device", lambda *a, **k: pytest.fail("should not be called")
    )

    result = runner.invoke(client_cmds.app, ["devices", "delete", "old-laptop"], input="n\n")

    assert result.exit_code == 0
    assert "Deleted" not in result.output


def test_devices_delete_with_yes_skips_confirmation(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    called = []
    monkeypatch.setattr(poller, "delete_device", lambda state, name: called.append(name))

    result = runner.invoke(client_cmds.app, ["devices", "delete", "old-laptop", "--yes"])

    assert result.exit_code == 0, result.output
    assert called == ["old-laptop"]


def test_devices_disable_calls_poller(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    called = []
    monkeypatch.setattr(poller, "disable_device", lambda state, name: called.append(name))

    result = runner.invoke(client_cmds.app, ["devices", "disable", "old-laptop"])

    assert result.exit_code == 0, result.output
    assert called == ["old-laptop"]
    assert "Disabled" in result.output


def test_devices_enable_calls_poller(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    called = []
    monkeypatch.setattr(poller, "enable_device", lambda state, name: called.append(name))

    result = runner.invoke(client_cmds.app, ["devices", "enable", "old-laptop"])

    assert result.exit_code == 0, result.output
    assert called == ["old-laptop"]
    assert "Enabled" in result.output


def test_devices_list_shows_devices_from_the_server(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(
        poller,
        "list_devices",
        lambda state: [
            {"name": "wb01", "enabled": True, "last_seen_at": None},
            {"name": "old", "enabled": False, "last_seen_at": "2024-01-01T00:00:00"},
        ],
    )

    result = runner.invoke(client_cmds.app, ["devices", "list"])

    assert result.exit_code == 0, result.output
    assert "wb01" in result.output
    assert "old" in result.output
    assert "offline" in result.output


def test_devices_list_shows_a_recently_seen_device_as_online(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(
        poller,
        "list_devices",
        lambda state: [
            {"name": "wb01", "enabled": True, "last_seen_at": datetime.now(UTC).isoformat()},
        ],
    )

    result = runner.invoke(client_cmds.app, ["devices", "list"])

    assert result.exit_code == 0, result.output
    assert "online" in result.output


def _wide_console(monkeypatch):
    # Keep every table cell on one line, so asserts see whole values.
    monkeypatch.setattr(client_cmds, "console", Console(width=200))


def test_devices_list_prints_labels_literally(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    _wide_console(monkeypatch)
    monkeypatch.setattr(
        poller,
        "list_devices",
        lambda state: [
            {"name": "wb01", "enabled": True, "last_seen_at": None, "label": "[red]x",
             "icon": None, "kind": None},
            {"name": "wb02", "enabled": True, "last_seen_at": None, "label": ":warning:",
             "icon": None, "kind": None},
        ],
    )

    result = runner.invoke(client_cmds.app, ["devices", "list"])

    assert result.exit_code == 0, result.output
    assert "[red]x" in result.output
    assert ":warning:" in result.output


def test_devices_list_shows_the_icon_override_or_the_detected_kind(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    _wide_console(monkeypatch)
    monkeypatch.setattr(
        poller,
        "list_devices",
        lambda state: [
            {"name": "wb01", "enabled": True, "last_seen_at": None, "label": None,
             "icon": "router", "kind": "wirenboard"},
            {"name": "wb02", "enabled": True, "last_seen_at": None, "label": None,
             "icon": None, "kind": "wirenboard"},
        ],
    )

    result = runner.invoke(client_cmds.app, ["devices", "list"])

    assert result.exit_code == 0, result.output
    rows = {line.split()[1]: line for line in result.output.splitlines() if "wb0" in line}
    assert "router" in rows["wb01"] and "(auto)" not in rows["wb01"]
    assert "wirenboard (auto)" in rows["wb02"]


def test_devices_list_shows_dashes_for_an_old_server(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    _wide_console(monkeypatch)
    # An old server's items have no label/icon/kind keys at all.
    monkeypatch.setattr(
        poller,
        "list_devices",
        lambda state: [{"name": "wb01", "enabled": True, "last_seen_at": None}],
    )

    result = runner.invoke(client_cmds.app, ["devices", "list"])

    assert result.exit_code == 0, result.output
    row = next(line for line in result.output.splitlines() if "wb01" in line)
    assert row.split()[1:5] == ["wb01", "│", "-", "│"]
    assert row.split()[5:7] == ["-", "│"]


def _display_server(monkeypatch, *, features=("device-display",), result=None):
    """Fake a server with (or without) the device-display feature; returns
    the list the bodies sent to /display are recorded in."""
    sent = []
    info = {"protocol_version": 1, "package_version": "0.4.0"}
    if features is not None:
        info["features"] = list(features)
    monkeypatch.setattr(poller, "fetch_server_version", lambda state: info)

    def fake_set(state, name, changes):
        sent.append((name, changes))
        row = {"name": name, "enabled": True, "last_seen_at": None,
               "label": None, "icon": None, "kind": None}
        row.update(result or {})
        return row

    monkeypatch.setattr(poller, "set_device_display", fake_set)
    return sent


def test_devices_label_sets_the_text_and_prints_the_row(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    _wide_console(monkeypatch)
    sent = _display_server(monkeypatch, result={"label": "Щиток, гараж"})

    result = runner.invoke(client_cmds.app, ["devices", "label", "wb01", "Щиток, гараж"])

    assert result.exit_code == 0, result.output
    assert sent == [("wb01", {"label": "Щиток, гараж"})]
    assert "Щиток, гараж" in result.output


def test_devices_label_clear_sends_null(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    sent = _display_server(monkeypatch)

    result = runner.invoke(client_cmds.app, ["devices", "label", "wb01", "--clear"])

    assert result.exit_code == 0, result.output
    assert sent == [("wb01", {"label": None})]


def test_devices_label_accepts_text_starting_with_a_dash_after_double_dash(
    tmp_path, monkeypatch
):
    _enrolled_state(tmp_path)
    sent = _display_server(monkeypatch)

    result = runner.invoke(client_cmds.app, ["devices", "label", "wb01", "--", "-48 V, щит"])

    assert result.exit_code == 0, result.output
    assert sent == [("wb01", {"label": "-48 V, щит"})]


@pytest.mark.parametrize(
    "args", [["wb01"], ["wb01", "garage", "--clear"]], ids=["neither", "both"]
)
def test_devices_label_needs_exactly_one_of_text_and_clear(tmp_path, monkeypatch, args):
    _enrolled_state(tmp_path)
    sent = _display_server(monkeypatch)

    result = runner.invoke(client_cmds.app, ["devices", "label", *args])

    assert result.exit_code == 2, result.output
    assert sent == []


def test_devices_icon_sets_an_override(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    sent = _display_server(monkeypatch, result={"icon": "router"})

    result = runner.invoke(client_cmds.app, ["devices", "icon", "wb01", "router"])

    assert result.exit_code == 0, result.output
    assert sent == [("wb01", {"icon": "router"})]
    assert "router" in result.output


def test_devices_icon_auto_sends_null_and_shows_a_dash_when_nothing_is_detected(
    tmp_path, monkeypatch
):
    _enrolled_state(tmp_path)
    _wide_console(monkeypatch)
    sent = _display_server(monkeypatch)

    result = runner.invoke(client_cmds.app, ["devices", "icon", "wb01", "auto"])

    assert result.exit_code == 0, result.output
    assert sent == [("wb01", {"icon": None})]
    row = next(line for line in result.output.splitlines() if "wb01" in line)
    # Name, Device label, Icon: both label and icon are "-".
    assert row.split()[1:7] == ["wb01", "│", "-", "│", "-", "│"]


def test_devices_icon_rejects_an_unknown_value_and_lists_the_set(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    sent = _display_server(monkeypatch)

    result = runner.invoke(client_cmds.app, ["devices", "icon", "wb01", "toaster"])

    assert result.exit_code == 2, result.output
    assert sent == []
    assert "wirenboard" in result.output


@pytest.mark.parametrize(
    "args", [["label", "wb01", "garage"], ["icon", "wb01", "router"]], ids=["label", "icon"]
)
@pytest.mark.parametrize("features", [None, []], ids=["no-key", "empty"])
def test_devices_display_commands_refuse_an_old_server(tmp_path, monkeypatch, args, features):
    _enrolled_state(tmp_path)
    sent = _display_server(monkeypatch, features=features)

    result = runner.invoke(client_cmds.app, ["devices", *args])

    assert result.exit_code == 1, result.output
    assert sent == []
    assert "this server does not support device labels yet" in result.output
    assert "upgrade frp-jump on the server" in result.output


def test_is_recent_treats_a_naive_timestamp_as_utc():
    naive_now = datetime.now(UTC).replace(tzinfo=None).isoformat()
    assert client_cmds._is_recent(naive_now, threshold_seconds=30.0) is True


def test_is_recent_is_false_for_none():
    assert client_cmds._is_recent(None, threshold_seconds=30.0) is False


def _write_keypair(path: Path, public_key: str) -> Path:
    path.write_text("private-key-material")
    path.with_suffix(".pub").write_text(public_key)
    return path


def _set_key_server(monkeypatch, *, features=("device-display", "set-key-v2")):
    """Fake a server's /version, with or without set-key-v2; returns the
    list the calls to poller.set_key are recorded in."""
    info = {"protocol_version": 1, "package_version": "0.3.26"}
    if features is not None:
        info["features"] = list(features)
    monkeypatch.setattr(poller, "fetch_server_version", lambda state: info)
    called = []
    monkeypatch.setattr(
        poller,
        "set_key",
        lambda state, identity_path, public_key, *, current_identity_path: called.append(
            (identity_path, public_key, current_identity_path)
        ),
    )
    return called


def test_set_key_signs_the_challenge_with_both_keys(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    key_path = _write_keypair(tmp_path / "new_key", "ssh-ed25519 AAAA... me@host\n")
    current_key_path = _write_keypair(tmp_path / "current_key", "ssh-ed25519 BBBB... me@host\n")
    called = _set_key_server(monkeypatch)

    result = runner.invoke(client_cmds.app, ["set-key", str(key_path), str(current_key_path)])

    assert result.exit_code == 0, result.output
    assert called == [(key_path, "ssh-ed25519 AAAA... me@host\n", current_key_path)]


def test_set_key_accepts_the_pub_sibling_too(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    key_path = _write_keypair(tmp_path / "new_key", "ssh-ed25519 AAAA... me@host\n")
    current_key_path = _write_keypair(tmp_path / "current_key", "ssh-ed25519 BBBB... me@host\n")
    called = _set_key_server(monkeypatch)

    result = runner.invoke(
        client_cmds.app,
        ["set-key", str(key_path.with_suffix(".pub")), str(current_key_path)],
    )

    assert result.exit_code == 0, result.output
    assert called == [(key_path, "ssh-ed25519 AAAA... me@host\n", current_key_path)]


@pytest.mark.parametrize(
    "features", [None, [], ["device-display"]], ids=["no-key", "empty", "older"]
)
def test_set_key_refuses_a_server_too_old_for_it(tmp_path, monkeypatch, features):
    """An older server wants other signatures and would only answer
    "signature verification failed": say which side to upgrade instead."""
    _enrolled_state(tmp_path)
    key_path = _write_keypair(tmp_path / "new_key", "ssh-ed25519 AAAA... me@host\n")
    current_key_path = _write_keypair(tmp_path / "current_key", "ssh-ed25519 BBBB... me@host\n")
    called = _set_key_server(monkeypatch, features=features)

    result = runner.invoke(client_cmds.app, ["set-key", str(key_path), str(current_key_path)])

    assert result.exit_code == 1, result.output
    assert called == []
    output = " ".join(result.output.split())
    assert "this server is too old for set-key" in output
    assert "frp-jump-server users set-key" in output


def test_set_key_rejects_a_missing_pub_file(tmp_path):
    _enrolled_state(tmp_path)
    key_path = tmp_path / "new_key"
    key_path.write_text("private-key-material")
    current_key_path = _write_keypair(tmp_path / "current_key", "ssh-ed25519 BBBB... me@host\n")

    result = runner.invoke(client_cmds.app, ["set-key", str(key_path), str(current_key_path)])

    assert result.exit_code == 1
    assert "could not find" in result.output


def test_set_key_rejects_an_empty_pub_file(tmp_path):
    _enrolled_state(tmp_path)
    key_path = tmp_path / "new_key"
    key_path.write_text("private-key-material")
    key_path.with_suffix(".pub").write_text("")
    current_key_path = _write_keypair(tmp_path / "current_key", "ssh-ed25519 BBBB... me@host\n")

    result = runner.invoke(client_cmds.app, ["set-key", str(key_path), str(current_key_path)])

    assert result.exit_code == 1
    assert "empty" in result.output


def test_status_flags_an_exposed_port_nothing_is_listening_on(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(
        poller,
        "fetch_desired_state",
        lambda state: {
            "exposed": [{"grant_id": "g1", "target_port": 8080}],
            "consumed": [],
        },
    )
    monkeypatch.setattr(poller, "is_listening", lambda port: False)

    result = runner.invoke(client_cmds.app, ["status"])

    assert result.exit_code == 0, result.output
    assert "8080" in result.output
    assert "no -- nothing is listening" in result.output


def test_status_reports_an_exposed_port_that_is_listening(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(
        poller,
        "fetch_desired_state",
        lambda state: {
            "exposed": [{"grant_id": "g1", "target_port": 22}],
            "consumed": [],
        },
    )
    monkeypatch.setattr(poller, "is_listening", lambda port: True)

    result = runner.invoke(client_cmds.app, ["status"])

    assert result.exit_code == 0, result.output
    assert "22" in result.output
    assert "yes" in result.output


def test_doctor_reports_a_compatible_protocol_version(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(client_cmds.poller, "send_heartbeat", lambda state, agent_version: None)
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "frpc").touch()
    monkeypatch.setattr(
        client_cmds.poller,
        "fetch_server_version",
        lambda state: {
            "protocol_version": client_cmds.PROTOCOL_VERSION,
            "package_version": "0.3.3",
        },
    )

    result = runner.invoke(client_cmds.app, ["doctor"])

    assert result.exit_code == 0, result.output
    assert "protocol compatible" in result.output


def test_doctor_reports_a_protocol_mismatch(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(client_cmds.poller, "send_heartbeat", lambda state, agent_version: None)
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "frpc").touch()
    monkeypatch.setattr(
        client_cmds.poller,
        "fetch_server_version",
        lambda state: {
            "protocol_version": client_cmds.PROTOCOL_VERSION + 1,
            "package_version": "9.9.9",
        },
    )

    result = runner.invoke(client_cmds.app, ["doctor"])

    assert result.exit_code == 1
    assert "protocol mismatch" in result.output


def test_run_uses_the_default_poll_interval_when_not_overridden(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(client_cmds, "_make_driver_with_retry", lambda settings: object())
    captured = {}
    monkeypatch.setattr(
        client_cmds.poller,
        "run_forever",
        lambda state, driver, **kwargs: captured.update(kwargs),
    )

    result = runner.invoke(client_cmds.app, ["run"])

    assert result.exit_code == 0, result.output
    assert captured["poll_interval_seconds"] == client_cmds.Settings().agent_poll_interval_seconds


def test_run_poll_interval_overrides_the_default(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(client_cmds, "_make_driver_with_retry", lambda settings: object())
    captured = {}
    monkeypatch.setattr(
        client_cmds.poller,
        "run_forever",
        lambda state, driver, **kwargs: captured.update(kwargs),
    )

    result = runner.invoke(client_cmds.app, ["run", "--poll-interval", "5"])

    assert result.exit_code == 0, result.output
    assert captured["poll_interval_seconds"] == 5.0


def test_commands_require_enrollment_first(tmp_path):
    commands = (
        ["devices", "list"],
        ["connect", "wb01:22"],
        ["disconnect", "wb01"],
        ["devices", "add-token"],
        ["set-key", "some.pub", "current.pub"],
        ["install-service"],
    )
    for args in commands:
        result = runner.invoke(client_cmds.app, args)
        assert result.exit_code == 1, args
        assert "not enrolled" in result.output, args


def test_install_service_finds_state_under_sudo_users_own_home(tmp_path, monkeypatch):
    """Regression test: enroll unprivileged (state under the real
    person's home), then `sudo frp-jump-client install-service` -- the
    pre-flight `_require_state` check must resolve the same sudo-aware
    home as `service_install.install` itself does, not root's."""
    monkeypatch.delenv("FRP_JUMP_DATA_DIR", raising=False)
    home = tmp_path / "home" / "alice"
    _enrolled_state(home / ".local" / "share" / "frp-jump")

    monkeypatch.setattr(client_cmds.os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_USER", "alice")
    monkeypatch.setattr(
        client_cmds.service_install, "resolve_target_home", lambda: (home, "alice")
    )
    monkeypatch.setattr(
        client_cmds.service_install,
        "install",
        lambda *, user, system_user=None: Path("/etc/systemd/system/x"),
    )

    result = runner.invoke(client_cmds.app, ["install-service"])

    assert result.exit_code == 0, result.output
    assert "not enrolled" not in result.output
    assert "Installed and started" in result.output


def test_enroll_rejects_user_and_system_user_together():
    result = runner.invoke(
        client_cmds.app,
        ["enroll", "https://ctl.example.com", "sometoken", "--user", "--system-user", "x"],
    )
    assert result.exit_code == 1
    assert "mutually exclusive" in result.output


def test_install_service_rejects_user_and_system_user_together():
    result = runner.invoke(
        client_cmds.app, ["install-service", "--user", "--system-user", "x"]
    )
    assert result.exit_code == 1
    assert "mutually exclusive" in result.output


def test_install_service_system_user_mode(tmp_path, monkeypatch):
    monkeypatch.delenv("FRP_JUMP_DATA_DIR", raising=False)
    state_dir = tmp_path / "var-lib" / "frp-jump-client"
    _enrolled_state(state_dir)

    monkeypatch.setattr(client_cmds.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        client_cmds.service_install, "ensure_system_user", lambda name: state_dir
    )
    monkeypatch.setattr(
        client_cmds.service_install,
        "install",
        lambda *, user, system_user=None: Path("/etc/systemd/system/x"),
    )

    result = runner.invoke(
        client_cmds.app, ["install-service", "--system-user", "frp-jump-client"]
    )

    assert result.exit_code == 0, result.output
    assert "Installed and started" in result.output


def test_disconnect_succeeds_and_keeps_the_profile_even_if_already_gone_server_side(
    tmp_path, monkeypatch
):
    """If the grant already disappeared server-side (device deleted, admin
    disabled it), disconnect is still a success (the desired end state --
    not connected -- is reached either way), and the profile is untouched."""
    _enrolled_state(tmp_path, profiles={"wb02": Profile(device_name="wb02", target_port=22)})

    def fake_disconnect(state, *, device_name, target_port, consumer_device_name=None):
        raise poller.NotConnectedError("not connected")

    monkeypatch.setattr(poller, "disconnect", fake_disconnect)

    result = runner.invoke(client_cmds.app, ["disconnect", "wb02"])

    assert result.exit_code == 0, result.output
    assert load(tmp_path).profiles == {"wb02": Profile(device_name="wb02", target_port=22)}


def test_devices_delete_prunes_profiles_pointing_at_the_deleted_device(tmp_path, monkeypatch):
    _enrolled_state(
        tmp_path,
        profiles={
            "old": Profile(device_name="old-laptop", target_port=22),
            "other": Profile(device_name="wb01", target_port=22),
        },
    )
    monkeypatch.setattr(poller, "delete_device", lambda state, name: None)

    result = runner.invoke(client_cmds.app, ["devices", "delete", "old-laptop", "--yes"])

    assert result.exit_code == 0, result.output
    assert list(load(tmp_path).profiles) == ["other"]


def test_set_p2p_disabled_persists_and_wakes_the_daemon(tmp_path):
    _enrolled_state(tmp_path)

    result = runner.invoke(client_cmds.app, ["set-p2p", "disabled"])

    assert result.exit_code == 0, result.output
    assert load(tmp_path).disable_p2p is True
    assert (tmp_path / "wake").exists()


def test_set_p2p_enabled_clears_a_previously_disabled_flag(tmp_path):
    _enrolled_state(tmp_path, disable_p2p=True)

    result = runner.invoke(client_cmds.app, ["set-p2p", "enabled"])

    assert result.exit_code == 0, result.output
    assert load(tmp_path).disable_p2p is False


def test_version_flag_prints_the_installed_version_and_exits():
    result = runner.invoke(client_cmds.app, ["--version"])

    assert result.exit_code == 0, result.output
    assert result.output.strip() == client_cmds._AGENT_VERSION


def test_bare_invocation_shows_help_instead_of_missing_command_error():
    """Click's own convention: `no_args_is_help` still exits non-zero (a
    UsageError, exit code 2) -- the point is that the full rich help text,
    including every subcommand, now shows instead of a bare "Missing
    command" one-liner with no further guidance."""
    result = runner.invoke(client_cmds.app, [])

    assert result.exit_code == 2
    assert "Missing command" not in result.output
    assert "enroll" in result.output
    assert "devices" in result.output


def test_bare_subcommand_group_shows_help_instead_of_missing_command_error():
    result = runner.invoke(client_cmds.app, ["devices"])

    assert result.exit_code == 2
    assert "Missing command" not in result.output
    assert "list" in result.output
    assert "add-token" in result.output


def test_devices_add_token_qr_encodes_the_line_without_the_placeholder(tmp_path, monkeypatch):
    _enrolled_state(tmp_path)
    monkeypatch.setattr(
        poller,
        "add_device",
        lambda state, *, device_name_hint=None: {"token": "newtok", "device_name_hint": None},
    )
    seen = []
    monkeypatch.setattr(client_cmds, "enroll_qr", lambda text: seen.append(text) or "QR")

    result = runner.invoke(client_cmds.app, ["devices", "add-token", "--qr"])

    assert result.exit_code == 0, result.output
    assert seen == ["frp-jump-client enroll https://ctl.example.com newtok"]
    assert "QR" in result.output


def test_enroll_qr_draws_two_module_rows_per_line():
    import segno

    text = "frp-jump-client enroll https://ctl.example.com newtok"
    size = len(list(segno.make(text, error="m").matrix_iter(border=4)))
    lines = client_cmds.enroll_qr(text).splitlines()
    assert len(lines) == (size + 1) // 2
    assert all(len(line) == size for line in lines)


def test_enroll_qr_glyphs_draw_the_light_modules():
    import segno

    text = "frp-jump-client enroll https://ctl.example.com newtok"
    dark = [[bool(m) for m in row] for row in segno.make(text, error="m").matrix_iter(border=4)]
    light_halves = {
        "\u2588": (True, True),
        "\u2580": (True, False),
        "\u2584": (False, True),
        " ": (False, False),
    }
    drawn = []
    for line in client_cmds.enroll_qr(text).splitlines():
        drawn.append([not light_halves[c][0] for c in line])
        drawn.append([not light_halves[c][1] for c in line])
    assert drawn[: len(dark)] == dark


def test_connect_keeps_what_the_daemon_saved_while_the_grant_was_being_created(
    tmp_path, monkeypatch
):
    """Regression: `connect` used to save the state it loaded at start-up.
    The running daemon saves its port allocation for the new grant in the
    meantime, and `connect` overwrote it with the stale copy -- or the
    daemon overwrote the profile and pin. Both writes must survive."""
    _enrolled_state(tmp_path)

    def fake_connect(state, *, device_name, target_port, protocol):
        # The daemon's cycle runs while the server request is in flight.
        daemon_view = load(tmp_path)
        daemon_view.local_ports["g-other"] = 40005
        save(tmp_path, daemon_view)
        return {"grant_id": "g1"}

    monkeypatch.setattr(poller, "connect", fake_connect)
    monkeypatch.setattr(poller, "is_bindable", lambda port: True)
    monkeypatch.setattr(client_cmds, "_wait_for_local_port", lambda data_dir, grant_id: 9090)

    result = runner.invoke(
        client_cmds.app, ["connect", "wb02:9090", "--local-port", "9090", "--as", "wb02-web"]
    )

    assert result.exit_code == 0, result.output
    reloaded = load(tmp_path)
    assert reloaded.local_ports == {"g-other": 40005, "g1": 9090}
    assert reloaded.profiles["wb02-web"] == Profile(device_name="wb02", target_port=9090)
