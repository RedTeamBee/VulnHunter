"""Runner-level sandbox profile for PoC execution.

A proof-of-concept run needs a standing execution profile, not a
per-run improvisation: which container image, whether the network is
reachable at all, which destinations are allowed when it is, and
whether traffic is recorded. This module is that profile as a
versioned JSON artifact, validated and rendered to a concrete
container invocation by code alone.

Profile rules (all enforced at load):

- ``egress`` is ``deny`` (the default), ``allowlist`` or ``open``.
  Deny is the standing default: a profile that says nothing about the
  network gets no network.
- ``allowlist`` names the only reachable destinations, as ``host`` or
  ``host:port`` entries (a leading ``*.`` wildcard is allowed). An
  allowlist with no entries, entries under any other egress mode, and
  malformed entries are all errors.
- An allowlist is enforced by an interception proxy, not by the
  container runtime's network flag alone, so ``allowlist`` requires
  ``interception: "record"`` — the proxy is what both enforces the
  list and records what was attempted. ``deny`` requires interception
  ``off`` (there is no traffic to record); ``open`` allows either.
- ``open`` egress must be acknowledged in the profile itself
  (``acknowledge_open: true``); an unacknowledged open profile is an
  error, never a silent default.
- The image reference may carry a digest (``name@sha256:<64 hex>``);
  a malformed digest is an error, because the digest is what a
  finding's receipt binds.

The rendered execution plan is honest about enforcement: deny maps to
the runtime's no-network flag, allowlist maps to no direct network
plus a named proxy requirement, and open maps to the default bridge
with the acknowledgment recorded. This module renders the plan; it
never runs a container.

Layer: CONTRACT (pure validation and argv rendering over a profile
artifact; which findings need which profile stays in the skills).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1"
DEFAULT_IMAGE = "vh-base"
EGRESS_MODES = ("deny", "allowlist", "open")
INTERCEPTION_MODES = ("off", "record")

_HOST = re.compile(r"^(\*\.)?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


@dataclass
class SandboxProfile:
    """One validated sandbox profile."""

    name: str = "default"
    image: str = DEFAULT_IMAGE
    egress: str = "deny"
    allowlist: list[str] = field(default_factory=list)
    interception: str = "off"
    acknowledge_open: bool = False
    read_only_root: bool = True
    writable_tmp: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "name": self.name,
            "image": self.image,
            "egress": self.egress,
            "allowlist": list(self.allowlist),
            "interception": self.interception,
            "acknowledge_open": self.acknowledge_open,
            "read_only_root": self.read_only_root,
            "writable_tmp": self.writable_tmp,
        }


def default_profile() -> SandboxProfile:
    """The standing profile: container, egress denied, no interception."""
    return SandboxProfile()


def _check_image(image: Any) -> str:
    if not isinstance(image, str) or not image.strip():
        raise ValueError("profile image must be a non-empty string")
    image = image.strip()
    if "@" in image:
        _, _, digest = image.partition("@")
        if not _DIGEST.match(digest):
            raise ValueError(
                f"profile image digest must be sha256:<64 hex>, got {digest!r}"
            )
    if any(ch.isspace() for ch in image):
        raise ValueError("profile image must not contain whitespace")
    return image


def _check_allowlist(raw: Any) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("profile allowlist must be a list of host or host:port entries")
    entries: list[str] = []
    for entry in raw:
        if not isinstance(entry, str) or not _HOST.match(entry.strip()):
            raise ValueError(
                f"allowlist entry {entry!r} is not a host or host:port "
                "(a leading *. wildcard is allowed; no scheme or path)"
            )
        host = entry.strip()
        if ":" in host:
            port = int(host.rpartition(":")[2])
            if not 1 <= port <= 65535:
                raise ValueError(f"allowlist entry {entry!r} has a port outside 1..65535")
        if host not in entries:
            entries.append(host)
    return entries


def validate_profile(body: Any) -> SandboxProfile:
    """Validate a decoded profile body; raise ValueError naming the fault."""
    if not isinstance(body, dict):
        raise ValueError("sandbox profile must be a JSON object")
    version = body.get("schema_version", SCHEMA_VERSION)
    if str(version) != SCHEMA_VERSION:
        raise ValueError(f"unsupported sandbox profile schema_version {version!r}")
    profile = SandboxProfile(
        name=str(body.get("name") or "default"),
        image=_check_image(body.get("image", DEFAULT_IMAGE)),
        egress=str(body.get("egress") or "deny").strip().lower(),
        allowlist=_check_allowlist(body.get("allowlist")),
        interception=str(body.get("interception") or "off").strip().lower(),
        acknowledge_open=body.get("acknowledge_open") is True,
        read_only_root=body.get("read_only_root") is not False,
        writable_tmp=body.get("writable_tmp") is not False,
    )
    if profile.egress not in EGRESS_MODES:
        raise ValueError(
            f"profile egress must be one of {', '.join(EGRESS_MODES)}, got {profile.egress!r}"
        )
    if profile.interception not in INTERCEPTION_MODES:
        raise ValueError(
            f"profile interception must be one of {', '.join(INTERCEPTION_MODES)}, "
            f"got {profile.interception!r}"
        )
    if profile.egress == "allowlist" and not profile.allowlist:
        raise ValueError("egress allowlist needs at least one allowlist entry")
    if profile.egress != "allowlist" and profile.allowlist:
        raise ValueError("allowlist entries are only meaningful with egress allowlist")
    if profile.egress == "allowlist" and profile.interception != "record":
        raise ValueError(
            "egress allowlist requires interception record: the interception "
            "proxy is what enforces the list"
        )
    if profile.egress == "deny" and profile.interception != "off":
        raise ValueError("egress deny requires interception off: there is no traffic to record")
    if profile.egress == "open" and not profile.acknowledge_open:
        raise ValueError(
            "egress open requires acknowledge_open: true in the profile; "
            "open networking is never a silent default"
        )
    return profile


def load_profile(path: Path) -> SandboxProfile:
    """Load and validate a sandbox profile artifact from disk."""
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read sandbox profile {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"sandbox profile {path} is not valid JSON: {exc}") from exc
    return validate_profile(body)


@dataclass
class ExecutionPlan:
    """A profile rendered against one command: the concrete invocation."""

    profile: SandboxProfile
    argv: list[str]
    network_mode: str
    egress_enforcement: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile.as_dict(),
            "argv": list(self.argv),
            "network_mode": self.network_mode,
            "egress_enforcement": self.egress_enforcement,
        }


def execution_plan(profile: SandboxProfile, command: list[str]) -> ExecutionPlan:
    """Render a profile to a container invocation for ``command``.

    The argv is a docker-style invocation; the plan records how egress
    is enforced so a receipt can name it: ``network-none`` for deny,
    ``interception-proxy`` for allowlist (the container itself gets no
    direct network; the recording proxy is the only way out), and
    ``bridge-acknowledged`` for open.
    """
    argv: list[str] = ["docker", "run", "--rm"]
    if profile.egress == "open":
        network_mode, enforcement = "bridge", "bridge-acknowledged"
    else:
        argv += ["--network", "none"]
        network_mode = "none"
        enforcement = "network-none" if profile.egress == "deny" else "interception-proxy"
    if profile.read_only_root:
        argv.append("--read-only")
    if profile.writable_tmp:
        argv += ["--tmpfs", "/tmp"]
    argv.append(profile.image)
    argv += list(command)
    return ExecutionPlan(
        profile=profile, argv=argv, network_mode=network_mode,
        egress_enforcement=enforcement,
    )
