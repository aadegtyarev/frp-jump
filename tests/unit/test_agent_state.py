import json
import os
from pathlib import Path

import pytest

from frp_jump.agent.state import AgentState, Profile, load, save, state_path


def _state(**overrides) -> AgentState:
    base = dict(
        device_id="dev-1",
        device_name="wb01",
        control_url="https://tunnel.example.com",
        relay_addr="relay.example.com",
        relay_port=7000,
        api_token="tok",
        cert_pem="cert",
        key_pem="key",
        ca_cert_pem="ca",
    )
    base.update(overrides)
    return AgentState(**base)


def test_load_returns_none_when_no_state_file(tmp_path) -> None:
    assert load(tmp_path) is None


def test_save_then_load_round_trips(tmp_path) -> None:
    state = _state(local_ports={"grant-1": 5000})
    save(tmp_path, state)
    loaded = load(tmp_path)
    assert loaded == state


def test_save_then_load_round_trips_profiles(tmp_path) -> None:
    state = _state(profiles={"wb01-ssh": Profile(device_name="wb01", target_port=22)})
    save(tmp_path, state)
    loaded = load(tmp_path)
    assert loaded == state
    assert loaded.profiles["wb01-ssh"].target_port == 22


def test_save_writes_file_with_restricted_permissions(tmp_path) -> None:
    save(tmp_path, _state())
    mode = (tmp_path / "state.json").stat().st_mode & 0o777
    assert mode == 0o600


def test_save_does_not_chmod_a_symlink_swapped_in_for_the_temp_file(tmp_path, monkeypatch) -> None:
    # Under `sudo ... enroll` save() runs as root in a data dir the service
    # account owns; the account can swap the temp file for a symlink before
    # the save finishes, and a chmod by name would change the link's target.
    victim = tmp_path / "victim"
    victim.write_text("not state")
    victim.chmod(0o644)
    real_fsync = os.fsync
    swapped = []

    def fsync_then_swap(fd) -> None:
        real_fsync(fd)
        if not swapped:
            (tmp,) = tmp_path.glob(".state-*.tmp")
            tmp.unlink()
            tmp.symlink_to(victim)
            swapped.append(tmp)

    def no_chmod_by_name(*args, **kwargs) -> None:
        pytest.fail(f"save() called chmod by name: {args!r}")

    monkeypatch.setattr(os, "fsync", fsync_then_swap)
    monkeypatch.setattr(os, "chmod", no_chmod_by_name)
    save(tmp_path, _state())
    assert swapped
    assert victim.stat().st_mode & 0o777 == 0o644


def test_save_leaves_no_temp_file_behind(tmp_path) -> None:
    save(tmp_path, _state())
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


def test_save_overwrites_atomically_old_content_never_visible_truncated(tmp_path) -> None:
    save(tmp_path, _state(device_name="first"))
    save(tmp_path, _state(device_name="second"))
    # the only possible states after two saves are "first" or "second", in full
    loaded = load(tmp_path)
    assert loaded.device_name == "second"
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


def test_load_raises_clearly_on_corrupted_state_file(tmp_path) -> None:
    path = state_path(tmp_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("not json at all {{{")
    with pytest.raises(json.JSONDecodeError):
        load(tmp_path)


def test_update_state_saves_changes_made_in_the_block(tmp_path) -> None:
    from frp_jump.agent.state import update_state

    save(tmp_path, _state())
    with update_state(tmp_path) as state:
        state.profiles["web"] = Profile(device_name="wb02", target_port=80)

    assert load(tmp_path).profiles == {"web": Profile(device_name="wb02", target_port=80)}


def test_update_state_saves_nothing_when_the_block_raises(tmp_path) -> None:
    from frp_jump.agent.state import update_state

    save(tmp_path, _state())
    with pytest.raises(RuntimeError), update_state(tmp_path) as state:
        state.profiles["web"] = Profile(device_name="wb02", target_port=80)
        raise RuntimeError

    assert load(tmp_path).profiles == {}


def test_update_state_raises_when_not_enrolled(tmp_path) -> None:
    from frp_jump.agent.state import update_state

    with pytest.raises(FileNotFoundError), update_state(tmp_path):
        pass


def test_update_state_waits_for_a_held_lock(tmp_path) -> None:
    import threading

    from frp_jump.agent.state import locked, update_state

    save(tmp_path, _state())
    done = threading.Event()

    def writer() -> None:
        with update_state(tmp_path) as state:
            state.disable_p2p = True
        done.set()

    with locked(tmp_path):
        thread = threading.Thread(target=writer)
        thread.start()
        assert not done.wait(0.2)
    thread.join(timeout=5)

    assert done.is_set()
    assert load(tmp_path).disable_p2p is True


def test_locked_creates_a_lock_file_only_its_owner_can_open(tmp_path) -> None:
    import stat

    from frp_jump.agent.state import lock_path, locked

    with locked(tmp_path):
        pass

    mode = lock_path(tmp_path).lstat().st_mode
    assert stat.S_ISREG(mode)
    assert stat.S_IMODE(mode) == 0o600


def test_locked_ignores_a_lock_held_on_the_old_world_readable_state_lock(tmp_path) -> None:
    # Earlier versions locked a 0644 "state.lock"; a descriptor another account
    # opened back then must not block anything now.
    import fcntl
    import threading

    from frp_jump.agent.state import locked

    legacy = tmp_path / "state.lock"
    legacy.touch(mode=0o644)
    done = threading.Event()

    def take() -> None:
        with locked(tmp_path):
            done.set()

    with open(legacy, "rb") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        threading.Thread(target=take, daemon=True).start()
        assert done.wait(5)


def _forbid_opens_outside_cwd(monkeypatch) -> None:
    real_open = os.open

    def guarded(path, *args, **kwargs):
        text = os.fsdecode(path)
        if os.path.isabs(text) or ".." in Path(text).parts or text.startswith("file:"):
            pytest.fail(f"opened {text!r}")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", guarded)


def test_locked_does_not_follow_a_symlink_planted_as_the_lock_file(tmp_path, monkeypatch) -> None:
    from frp_jump.agent.state import lock_path, locked

    monkeypatch.chdir(tmp_path)
    data_dir = Path("data")
    data_dir.mkdir()
    lock_path(data_dir).symlink_to("victim")
    _forbid_opens_outside_cwd(monkeypatch)

    with pytest.raises(OSError), locked(data_dir):
        pass

    assert not (data_dir / "victim").exists()


def test_locked_refuses_a_directory_planted_as_the_lock_file(tmp_path) -> None:
    from frp_jump.agent.state import lock_path, locked

    lock_path(tmp_path).mkdir()

    with pytest.raises(OSError), locked(tmp_path):
        pass


def test_locked_under_root_hands_a_new_lock_file_to_the_data_dir_owner(
    tmp_path, monkeypatch
) -> None:
    from frp_jump.agent.state import locked

    if os.geteuid() == 0:
        pytest.skip("needs a data dir owned by an account other than root")
    chowned = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: chowned.append((uid, gid)))

    with locked(tmp_path):
        pass
    with locked(tmp_path):
        pass

    owner = tmp_path.stat()
    # Only the call that created the file re-owns it, never an existing file.
    assert chowned == [(owner.st_uid, owner.st_gid)]
