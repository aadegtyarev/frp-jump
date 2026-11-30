import contextlib
import datetime
import sqlite3
import subprocess
import tempfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from frp_jump.cli import server_cmds
from frp_jump.driver.base import ServiceProtocol
from frp_jump.server import registry

runner = CliRunner()

_TTL = datetime.timedelta(hours=24)


def _make_user(db_session):
    with tempfile.TemporaryDirectory() as tmp:
        key_path = Path(tmp) / "id"
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path)],
            check=True,
            capture_output=True,
        )
        public_key = key_path.with_suffix(".pub").read_text()
    return registry.create_user(db_session, public_key=public_key, label="alice")


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", True),
        ("127.5.5.5", True),
        ("::1", True),
        ("localhost", True),
        ("0.0.0.0", False),
        ("10.0.0.5", False),
        ("tunnel.example.com", False),
    ],
)
def test_is_loopback_host(host, expected) -> None:
    assert server_cmds._is_loopback_host(host) is expected


def test_install_service_wires_options_through(monkeypatch):
    captured = {}

    def fake_install(*, system_user, relay_public_addr, tls_cert_file, tls_key_file):
        captured["system_user"] = system_user
        captured["relay_public_addr"] = relay_public_addr
        captured["tls_cert_file"] = tls_cert_file
        captured["tls_key_file"] = tls_key_file
        return Path("/etc/systemd/system/frp-jump-server.service")

    monkeypatch.setattr(server_cmds.service_install, "install", fake_install)

    result = runner.invoke(
        server_cmds.app,
        ["install-service", "--relay-public-addr", "tunnel.example.com"],
    )

    assert result.exit_code == 0, result.output
    assert captured == {
        "system_user": "frp-jump",
        "relay_public_addr": "tunnel.example.com",
        "tls_cert_file": None,
        "tls_key_file": None,
    }
    assert "Installed and started" in result.output


def test_install_service_wires_tls_options_through(monkeypatch, tmp_path):
    captured = {}

    def fake_install(*, system_user, relay_public_addr, tls_cert_file, tls_key_file):
        captured["tls_cert_file"] = tls_cert_file
        captured["tls_key_file"] = tls_key_file
        return Path("/etc/systemd/system/frp-jump-server.service")

    monkeypatch.setattr(server_cmds.service_install, "install", fake_install)

    result = runner.invoke(
        server_cmds.app,
        [
            "install-service",
            "--relay-public-addr",
            "tunnel.example.com",
            "--tls-cert",
            str(tmp_path / "fullchain.pem"),
            "--tls-key",
            str(tmp_path / "privkey.pem"),
        ],
    )

    assert result.exit_code == 0, result.output
    assert captured["tls_cert_file"] == tmp_path / "fullchain.pem"
    assert captured["tls_key_file"] == tmp_path / "privkey.pem"


def test_install_service_reports_a_clean_error(monkeypatch):
    def fake_install(*, system_user, relay_public_addr, tls_cert_file, tls_key_file):
        raise server_cmds.service_install.ServiceInstallError("boom")

    monkeypatch.setattr(server_cmds.service_install, "install", fake_install)

    result = runner.invoke(server_cmds.app, ["install-service"])

    assert result.exit_code == 1
    assert "boom" in result.output


def test_version_flag_prints_the_installed_version_and_exits():
    result = runner.invoke(server_cmds.app, ["--version"])

    assert result.exit_code == 0, result.output
    assert result.output.strip() == server_cmds._PACKAGE_VERSION


def test_bare_invocation_shows_help_instead_of_missing_command_error():
    """Click's own convention: `no_args_is_help` still exits non-zero (a
    UsageError, exit code 2) -- the point is that the full rich help text,
    including every subcommand, now shows instead of a bare "Missing
    command" one-liner with no further guidance."""
    result = runner.invoke(server_cmds.app, [])

    assert result.exit_code == 2
    assert "Missing command" not in result.output
    assert "install-service" in result.output
    assert "users" in result.output


def test_bare_subcommand_group_shows_help_instead_of_missing_command_error():
    result = runner.invoke(server_cmds.app, ["users"])

    assert result.exit_code == 2
    assert "Missing command" not in result.output
    assert "add-key" in result.output
    assert "list" in result.output


def test_devices_list_shows_online_and_offline(db_session, monkeypatch):
    admin = _make_user(db_session)
    issued_online = registry.create_enroll_token(
        db_session, device_name_hint="wb01", created_by=admin.id, ttl=_TTL
    )
    online = registry.redeem_enroll_token(db_session, issued_online.token, cert_serial="1")
    issued_offline = registry.create_enroll_token(
        db_session, device_name_hint="old", created_by=admin.id, ttl=_TTL
    )
    offline = registry.redeem_enroll_token(db_session, issued_offline.token, cert_serial="2")

    online_row = registry.get_device(db_session, online.device.id)
    online_row.last_seen_at = datetime.datetime.now(datetime.UTC)
    offline_row = registry.get_device(db_session, offline.device.id)
    offline_row.last_seen_at = datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=1)
    db_session.add(online_row)
    db_session.add(offline_row)
    db_session.commit()

    monkeypatch.setattr(
        server_cmds, "_open_db", lambda settings: contextlib.nullcontext(db_session)
    )

    result = runner.invoke(server_cmds.app, ["devices", "list"])

    assert result.exit_code == 0, result.output
    assert "online" in result.output
    assert "offline" in result.output


def test_devices_list_shows_each_connection(db_session, monkeypatch):
    admin = _make_user(db_session)
    issued_exposer = registry.create_enroll_token(
        db_session, device_name_hint="wb01", created_by=admin.id, ttl=_TTL
    )
    exposer = registry.redeem_enroll_token(db_session, issued_exposer.token, cert_serial="1")
    issued_consumer = registry.create_enroll_token(
        db_session, device_name_hint="laptop", created_by=admin.id, ttl=_TTL
    )
    consumer = registry.redeem_enroll_token(db_session, issued_consumer.token, cert_serial="2")

    service = registry.create_service(
        db_session,
        device_id=exposer.device.id,
        name="svc-wb01-22",
        target_port=22,
        protocol=ServiceProtocol.SSH,
    )
    registry.create_grant(db_session, service_id=service.id, consumer_device_id=consumer.device.id)

    monkeypatch.setattr(
        server_cmds, "_open_db", lambda settings: contextlib.nullcontext(db_session)
    )

    result = runner.invoke(server_cmds.app, ["devices", "list"], env={"COLUMNS": "200"})

    assert result.exit_code == 0, result.output
    assert "exposes :22" in result.output
    assert "-> wb01:22" in result.output


def test_admin_command_reports_a_newer_database_and_exits_1(tmp_path, monkeypatch):
    from frp_jump.server.db import make_engine

    monkeypatch.setenv("FRP_JUMP_DATA_DIR", str(tmp_path))
    db_path = server_cmds.bootstrap.db_path(server_cmds.Settings())
    make_engine(db_path).dispose()
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE schema_version SET version = 99")
    conn.commit()
    conn.close()

    result = runner.invoke(server_cmds.app, ["users", "list"])

    assert result.exit_code == 1
    assert "schema version 99 is newer than this frp-jump supports" in result.output


class _FakeRelayDriver:
    def __init__(self, **kwargs):
        pass

    def apply(self, desired):
        pass

    def stop(self):
        pass


class _FakePolicyServer:
    url = "http://127.0.0.1:1/policy"

    def __init__(self, engine, *, require_device_auth):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


def test_run_clears_oversized_agent_versions_before_serving(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from frp_jump.common.settings import Settings
    from frp_jump.server.db import make_engine, make_session

    config_file = tmp_path / "config.toml"
    config_file.write_text("")
    monkeypatch.setenv("FRP_JUMP_CONFIG_FILE", str(config_file))
    settings = Settings(data_dir=tmp_path, relay_public_addr="127.0.0.1", api_host="127.0.0.1")
    monkeypatch.setattr(server_cmds, "Settings", lambda: settings)
    db_path = server_cmds.bootstrap.db_path(settings)
    engine = make_engine(db_path)
    with make_session(engine) as db:
        admin = _make_user(db)
        issued = registry.create_enroll_token(
            db, device_name_hint="wb01", created_by=admin.id, ttl=_TTL
        )
        device_id = registry.redeem_enroll_token(db, issued.token, cert_serial="1").device.id
    engine.dispose()
    # Written straight to the table, as a server without the cap could have.
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE devices SET agent_version = ? WHERE id = ?", ("v" * 100_000, device_id))
    conn.commit()
    conn.close()

    monkeypatch.setattr(
        server_cmds.bootstrap, "load_or_create_ca", lambda s: SimpleNamespace(cert_pem=b"ca")
    )
    monkeypatch.setattr(
        server_cmds.bootstrap,
        "load_or_create_relay_cert",
        lambda s, ca: SimpleNamespace(cert_pem=b"cert", key_pem=b"key"),
    )
    monkeypatch.setattr(
        server_cmds, "ensure_installed", lambda d, *, version: SimpleNamespace(frps=d / "frps")
    )
    monkeypatch.setattr(server_cmds, "FrpsRelayDriver", _FakeRelayDriver)
    monkeypatch.setattr(server_cmds, "RelayPolicyServer", _FakePolicyServer)
    seen = []

    def fake_serve(web_app, **kwargs):
        with make_session(web_app.state.engine) as db:
            seen.append(registry.get_device(db, device_id).agent_version)

    monkeypatch.setattr(server_cmds.uvicorn, "run", fake_serve)

    result = runner.invoke(server_cmds.app, ["run"])

    assert result.exit_code == 0, result.output
    assert seen == [None]


def _device_with_label(db_session, label):
    admin = _make_user(db_session)
    issued = registry.create_enroll_token(
        db_session, device_name_hint="wb01", created_by=admin.id, ttl=_TTL
    )
    enrolled = registry.redeem_enroll_token(db_session, issued.token, cert_serial="1")
    registry.set_device_display(db_session, enrolled.device.id, label=label)
    return admin


@pytest.mark.parametrize("label", ["[red]x", ":warning:", "Щиток, гараж"])
def test_devices_list_prints_the_device_label_literally(db_session, monkeypatch, label):
    _device_with_label(db_session, label)
    monkeypatch.setattr(
        server_cmds, "_open_db", lambda settings: contextlib.nullcontext(db_session)
    )

    result = runner.invoke(server_cmds.app, ["devices", "list"], env={"COLUMNS": "200"})

    assert result.exit_code == 0, result.output
    assert "Device label" in result.output
    assert label in result.output


@pytest.mark.parametrize("label", ["[red]x", ":warning:", "Щиток, гараж"])
def test_users_show_prints_the_device_label_literally(db_session, monkeypatch, label):
    admin = _device_with_label(db_session, label)
    monkeypatch.setattr(
        server_cmds, "_open_db", lambda settings: contextlib.nullcontext(db_session)
    )

    result = runner.invoke(server_cmds.app, ["users", "show", admin.label], env={"COLUMNS": "200"})

    assert result.exit_code == 0, result.output
    assert f"Device label: {label}" in result.output
