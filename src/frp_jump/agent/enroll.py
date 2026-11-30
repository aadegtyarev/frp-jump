"""Enrollment: trade either a one-time admin-issued token, or proof of an
already-registered SSH key, for this device's identity (cert, api token,
relay connection info) -- and persist it.
"""

from __future__ import annotations

import base64
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from frp_jump.agent.state import AgentState, save
from frp_jump.common import ssh_signing
from frp_jump.common.api import AGENT_API_PREFIX, ControlURLValueError, require_https_url

# Longer than agent/poller.py's routine per-request timeout: enroll also
# does a CA-signing round trip server-side, and it's a one-off interactive
# command, not a background poll -- worth waiting a bit longer for.
_ENROLL_TIMEOUT_SECONDS = 30.0


class EnrollError(RuntimeError):
    pass


def enroll(
    *, control_url: str, token: str, data_dir: Path, requested_name: str | None = None
) -> AgentState:
    try:
        control_url = require_https_url(control_url)
    except ControlURLValueError as exc:
        raise EnrollError(str(exc)) from exc
    request_body = {"token": token, "requested_name": requested_name}
    try:
        resp = httpx.post(
            f"{control_url}{AGENT_API_PREFIX}/enroll",
            json=request_body,
            timeout=_ENROLL_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as exc:
        raise EnrollError(f"could not reach {control_url}: {exc}") from exc
    if resp.status_code != 200:
        raise EnrollError(f"enroll failed ({resp.status_code}): {resp.text}")

    body = resp.json()
    state = AgentState(
        device_id=body["device_id"],
        device_name=body["device_name"],
        control_url=control_url,
        relay_addr=body["server_addr"],
        relay_port=body["server_port"],
        api_token=body["api_token"],
        cert_pem=body["cert_pem"],
        key_pem=body["key_pem"],
        ca_cert_pem=body["ca_cert_pem"],
    )
    save(data_dir, state)
    return state


def enroll_by_key(
    *, control_url: str, identity_path: Path, public_key: str, name: str, data_dir: Path
) -> AgentState:
    """Enroll using an already-registered SSH key instead of a one-time
    token: prove possession of the private key at ``identity_path`` by
    signing a server-issued challenge (see ``common/ssh_signing.py``).

    The signed message names the host this client dialled, so a server
    that passes the challenge on from another one gets a signature that
    other server refuses. A server too old to check that would accept the
    old bare-nonce signature from anyone who relays it, so this refuses to
    enroll by key with it at all."""
    try:
        control_url = require_https_url(control_url)
    except ControlURLValueError as exc:
        raise EnrollError(str(exc)) from exc
    server_host = ssh_signing.canonical_host(urlsplit(control_url).hostname or "")
    try:
        resp = httpx.get(
            f"{control_url}{AGENT_API_PREFIX}/version", timeout=_ENROLL_TIMEOUT_SECONDS
        )
    except httpx.HTTPError as exc:
        raise EnrollError(f"could not reach {control_url}: {exc}") from exc
    if resp.status_code != 200:
        raise EnrollError(f"version check failed ({resp.status_code}): {resp.text}")
    # An old server sends no "features" key at all.
    if ssh_signing.FEATURE_ENROLL_V2 not in (resp.json().get("features") or []):
        raise EnrollError(ssh_signing.SERVER_TOO_OLD_FOR_KEY_ENROLL)
    try:
        resp = httpx.post(
            f"{control_url}{AGENT_API_PREFIX}/enroll/challenge",
            json={"public_key": public_key},
            timeout=_ENROLL_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as exc:
        raise EnrollError(f"could not reach {control_url}: {exc}") from exc
    if resp.status_code != 200:
        raise EnrollError(f"could not start key-based enroll ({resp.status_code}): {resp.text}")
    challenge = resp.json()

    message = ssh_signing.enroll_message(server_host, base64.b64decode(challenge["challenge"]))
    try:
        signature = ssh_signing.sign(
            identity_path, message, namespace=ssh_signing.ENROLL_NAMESPACE
        )
    except ssh_signing.SshSigningError as exc:
        raise EnrollError(f"could not sign the challenge with {identity_path}: {exc}") from exc

    request_body = {
        "challenge_id": challenge["challenge_id"],
        "signature": base64.b64encode(signature).decode("ascii"),
        "requested_name": name,
        "server_name": server_host,
    }
    try:
        resp = httpx.post(
            f"{control_url}{AGENT_API_PREFIX}/enroll/by-key",
            json=request_body,
            timeout=_ENROLL_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as exc:
        raise EnrollError(f"could not reach {control_url}: {exc}") from exc
    if resp.status_code != 200:
        raise EnrollError(f"enroll failed ({resp.status_code}): {resp.text}")

    body = resp.json()
    state = AgentState(
        device_id=body["device_id"],
        device_name=body["device_name"],
        control_url=control_url,
        relay_addr=body["server_addr"],
        relay_port=body["server_port"],
        api_token=body["api_token"],
        cert_pem=body["cert_pem"],
        key_pem=body["key_pem"],
        ca_cert_pem=body["ca_cert_pem"],
    )
    save(data_dir, state)
    return state
