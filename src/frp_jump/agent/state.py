"""Local agent state: this device's identity, connection info, and persisted
local port allocations for grants it consumes.

Stored as a single JSON file under the agent's data dir, including cert/key
material -- self-contained and easy to back up or inspect. Two different
"server" addresses are kept, deliberately: ``control_url`` is the
control-plane HTTP API (enroll/heartbeat/desired-state, whatever URL the
human passed to ``client enroll``); ``relay_addr``/``relay_port`` is the
frps relay's own address, learned from the enroll response, and is what the
frpc driver actually dials -- these are two different listeners on the
server and must not be conflated.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import stat
import tempfile
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass(slots=True)
class Profile:
    """A locally-named shortcut for a `connect` target -- purely client-side
    bookkeeping (this device's own memory of "what did I call that"), never
    sent to or known by the server. The server only ever sees
    (device_name, target_port); see ``registry.find_or_create_service``."""

    device_name: str
    target_port: int


@dataclass(slots=True)
class AgentState:
    device_id: str
    device_name: str
    control_url: str
    relay_addr: str
    relay_port: int
    api_token: str
    cert_pem: str
    key_pem: str
    ca_cert_pem: str
    local_ports: dict[str, int] = field(default_factory=dict)
    profiles: dict[str, Profile] = field(default_factory=dict)
    # Set via `set-p2p disabled` -- this device's own visitors skip xtcp
    # hole-punching entirely and go straight to the stcp relay. Per-device
    # (unlike `settings.xtcp_fallback_timeout_ms`, a global default) since
    # whether p2p can work at all depends on this device's own network
    # (NAT type, a VPN forcing all traffic through it, ...).
    disable_p2p: bool = False


def state_path(data_dir: Path) -> Path:
    return data_dir / "state.json"


def wake_path(data_dir: Path) -> Path:
    """A running `client run` sleeps between poll cycles in short
    increments, checking for this file (see ``poller.run_forever``) --
    a one-shot CLI command (`connect`/`disconnect`/...) touches it to
    make the next cycle happen within a second or two instead of waiting
    out the full poll interval. Harmless if no daemon is running: it just
    sits there until one starts and clears it."""
    return data_dir / "wake"


def request_wake(data_dir: Path) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    wake_path(data_dir).touch()


def lock_path(data_dir: Path) -> Path:
    # Not "state.lock", which earlier versions created 0644: another account
    # may still hold a descriptor opened back then, and no chmod revokes it.
    # A new name means a fresh inode nobody else could ever open.
    return data_dir / "state.json.lock"


@contextlib.contextmanager
def locked(data_dir: Path) -> Iterator[None]:
    """Serialise read-modify-write cycles on state.json between the `run`
    daemon and one-shot CLI commands. Without it, `connect` and the daemon
    both loaded state.json, changed different fields, and saved -- whoever
    saved last silently dropped the other's change. In practice the daemon
    won: `connect` created the grant server-side first, the daemon's next
    poll saw it and saved its own copy over the new profile and the
    `--local-port` pin.

    Held only around local file work, never around a network call, so a
    slow server can't stall a CLI command behind the daemon.

    Opened read-only: flock works on any descriptor. The file is 0600,
    because a readable descriptor is all flock needs -- with a world-readable
    lock file any local account could hold the lock and freeze the daemon
    and every state-writing command. A lock file created by `sudo` in a data
    dir another account owns is handed to that account, so it doesn't lock
    the owner out.
    """
    data_dir.mkdir(parents=True, exist_ok=True)
    fd = _open_lock_file(data_dir)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # closing releases the flock


def _open_lock_file(data_dir: Path) -> int:
    # Everything goes through one descriptor of the directory: the file is
    # created in, and its owner read from, the same directory, so swapping a
    # symlinked directory in the path between two lookups can't get root to
    # hand a file in some other directory to this one's owner.
    dir_fd = os.open(data_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        name = lock_path(data_dir).name
        # A planted symlink is refused, not followed; a planted FIFO can't
        # block the open itself (flock still waits: that's LOCK_NB's job).
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        while True:
            try:
                fd = os.open(name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dir_fd)
                created = True
                break
            except FileExistsError:
                pass
            try:
                fd = os.open(name, flags, dir_fd=dir_fd)
                created = False
                break
            except FileNotFoundError:
                continue  # removed in between: create it after all
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, "not a regular file", str(lock_path(data_dir)))
            # Only a file this call created is ever re-owned: an existing one
            # could be a hard link to any root-owned file.
            if created and os.geteuid() == 0:
                owner = os.fstat(dir_fd)
                if owner.st_uid != 0:
                    os.fchown(fd, owner.st_uid, owner.st_gid)
        except BaseException:
            os.close(fd)
            raise
        return fd
    finally:
        os.close(dir_fd)


@contextlib.contextmanager
def update_state(data_dir: Path) -> Iterator[AgentState]:
    """Lock, load the current state.json, let the caller change it, save.

    Use this instead of saving a state loaded earlier: anything another
    process wrote since then would be overwritten. Nothing is saved if
    the block raises.
    """
    with locked(data_dir):
        state = load(data_dir)
        if state is None:
            raise FileNotFoundError(state_path(data_dir))
        yield state
        save(data_dir, state)


def load(data_dir: Path) -> AgentState | None:
    path = state_path(data_dir)
    if not path.exists():
        return None
    data = json.loads(path.read_text())
    data["local_ports"] = {k: int(v) for k, v in data.get("local_ports", {}).items()}
    data["profiles"] = {k: Profile(**v) for k, v in data.get("profiles", {}).items()}
    return AgentState(**data)


def save(data_dir: Path, state: AgentState) -> None:
    """Write state.json atomically: this file is the *only* copy of the
    device's private key, cert, and API token, and gets rewritten on every
    newly-seen grant -- a truncate-then-write here on power loss (an IoT
    controller's normal failure mode) makes the device unrecoverable
    without a physical re-enroll. Write-to-temp + fsync + rename instead.
    """
    data_dir.mkdir(parents=True, exist_ok=True)
    path = state_path(data_dir)
    payload = json.dumps(asdict(state), indent=2).encode("utf-8")

    fd, tmp_name = tempfile.mkstemp(dir=data_dir, prefix=".state-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            # On the descriptor, not the name: the data dir may belong to
            # the service account while this runs as root (`sudo ...
            # enroll`), and a chmod by name would follow a symlink it put
            # in place of the temp file.
            os.fchmod(handle.fileno(), 0o600)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp_name)
        raise

    dir_fd = os.open(data_dir, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
