"""Contract tests for the toolbox manifest and the vh-base image.

The toolbox manifest (toolbox/toolbox.yaml) is the pin source of
truth: the seeders record the pin they were invoked under, and the
vh-base image definition installs exactly those pins. These tests
fail if the three drift apart, so a pin bump is one deliberate change
in the manifest plus its mirrors, never a silent divergence.
"""

from __future__ import annotations

import re
from pathlib import Path

from vulnhunter_common import seeders

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = REPO_ROOT / "toolbox" / "toolbox.yaml"
DOCKERFILE_PATH = REPO_ROOT / "toolbox" / "Dockerfile.vh-base"


def _manifest_tool_pins() -> dict[str, str]:
    """Extract {tool name: version pin} from toolbox.yaml's tool lists.

    The manifest's tool entries are a flat, regular shape (``- name:``
    followed by ``version:``), so a line scan is enough; this test
    deliberately avoids a YAML dependency the contract layer does not
    otherwise carry.
    """
    pins: dict[str, str] = {}
    current: str | None = None
    for line in MANIFEST_PATH.read_text(encoding="utf-8").splitlines():
        name_match = re.match(r"\s*-\s+name:\s*(\S+)\s*$", line)
        if name_match:
            current = name_match.group(1)
            continue
        version_match = re.match(r'\s+version:\s*"?([^"\s]+)"?\s*$', line)
        if version_match and current is not None:
            pins[current] = version_match.group(1)
            current = None
    return pins


def test_seeder_pins_match_manifest() -> None:
    pins = _manifest_tool_pins()
    for tool, pin in seeders.TOOL_PINS.items():
        assert pins.get(tool) == pin, (
            f"{tool}: seeders pin {pin} != toolbox manifest pin {pins.get(tool)}"
        )


def test_dockerfile_installs_the_manifest_pins() -> None:
    dockerfile = DOCKERFILE_PATH.read_text(encoding="utf-8")
    pins = _manifest_tool_pins()
    for tool, pin in seeders.TOOL_PINS.items():
        assert pin in dockerfile, f"{tool} pin {pin} not installed by Dockerfile.vh-base"
        assert pins[tool] == pin
    # tree-sitter is a manifest tool the image installs but the seeders
    # do not invoke; its pin must match too.
    assert pins["tree-sitter"] in dockerfile


def test_dockerfile_honours_the_manifest_contract() -> None:
    dockerfile = DOCKERFILE_PATH.read_text(encoding="utf-8")
    # Curated pinned base, never a rolling-release bundle.
    assert "FROM debian:bookworm-slim" in dockerfile
    # The image carries the manifest as JSON at the attested path.
    assert "/usr/local/share/vh-tools-manifest.json" in dockerfile
    # Downloads are checksum-verified before installation.
    assert "sha256sum -c" in dockerfile


WEB_DOCKERFILE_PATH = REPO_ROOT / "toolbox" / "Dockerfile.vh-web"
WEB_PINS = {
    "nuclei": "3.11.1",
    "httpx": "1.13.1",
    "katana": "1.9.0",
    "ffuf": "2.3.0",
    "sqlmap": "1.10",
    "playwright": "1.65.3",
}


def test_web_layer_pins_match_manifest() -> None:
    pins = _manifest_tool_pins()
    for tool, pin in WEB_PINS.items():
        assert pins.get(tool) == pin, (
            f"{tool}: vh-web pin {pin} != toolbox manifest pin {pins.get(tool)}"
        )


def test_web_dockerfile_installs_the_manifest_pins() -> None:
    dockerfile = WEB_DOCKERFILE_PATH.read_text(encoding="utf-8")
    pins = _manifest_tool_pins()
    for tool, pin in WEB_PINS.items():
        assert pin in dockerfile, f"{tool} pin {pin} not installed by Dockerfile.vh-web"
        assert pins[tool] == pin


def test_web_dockerfile_honours_the_manifest_contract() -> None:
    dockerfile = WEB_DOCKERFILE_PATH.read_text(encoding="utf-8")
    # The web layer builds on vh-base, never a rolling-release bundle.
    assert "FROM vh-base" in dockerfile
    # The image carries the manifest as JSON at the attested path.
    assert "/usr/local/share/vh-tools-manifest.json" in dockerfile
    # Downloads are checksum-verified before installation.
    assert "sha256sum -c" in dockerfile


WEB3_DOCKERFILE_PATH = REPO_ROOT / "toolbox" / "Dockerfile.vh-web3"
WEB3_PINS = {
    "slither": "0.11.6",
    "aderyn": "0.6.8",
    "foundry": "1.10.1",
    "echidna": "2.4.0",
}


def test_web3_layer_pins_match_manifest() -> None:
    pins = _manifest_tool_pins()
    for tool, pin in WEB3_PINS.items():
        assert pins.get(tool) == pin, (
            f"{tool}: vh-web3 pin {pin} != toolbox manifest pin {pins.get(tool)}"
        )


def test_web3_dockerfile_installs_the_manifest_pins() -> None:
    dockerfile = WEB3_DOCKERFILE_PATH.read_text(encoding="utf-8")
    pins = _manifest_tool_pins()
    for tool, pin in WEB3_PINS.items():
        assert pin in dockerfile, f"{tool} pin {pin} not installed by Dockerfile.vh-web3"
        assert pins[tool] == pin


def test_web3_dockerfile_honours_the_manifest_contract() -> None:
    dockerfile = WEB3_DOCKERFILE_PATH.read_text(encoding="utf-8")
    # The web3 layer builds on vh-base, never a rolling-release bundle.
    assert "FROM vh-base" in dockerfile
    # The image carries the manifest as JSON at the attested path.
    assert "/usr/local/share/vh-tools-manifest.json" in dockerfile
    # Downloads are checksum-verified before installation.
    assert "sha256sum -c" in dockerfile


RE_DOCKERFILE_PATH = REPO_ROOT / "toolbox" / "Dockerfile.vh-re"
RE_PINS = {
    "ghidra": "12.2",
    "rizin": "0.9.1",
    "capa": "10.0.0",
    "jadx": "1.5.7",
    "joern": "4.0.703",
    "codeql": "2.27.6",
    "frida-tools": "14.13.2",
    "angr": "10.0.8",
}


def test_re_layer_pins_match_manifest() -> None:
    pins = _manifest_tool_pins()
    for tool, pin in RE_PINS.items():
        assert pins.get(tool) == pin, (
            f"{tool}: vh-re pin {pin} != toolbox manifest pin {pins.get(tool)}"
        )


def test_re_dockerfile_installs_the_manifest_pins() -> None:
    dockerfile = RE_DOCKERFILE_PATH.read_text(encoding="utf-8")
    pins = _manifest_tool_pins()
    for tool, pin in RE_PINS.items():
        assert pin in dockerfile, f"{tool} pin {pin} not installed by Dockerfile.vh-re"
        assert pins[tool] == pin


def test_re_dockerfile_honours_the_manifest_contract() -> None:
    dockerfile = RE_DOCKERFILE_PATH.read_text(encoding="utf-8")
    # The re layer builds on vh-base, never a rolling-release bundle.
    assert "FROM vh-base" in dockerfile
    # The image carries the manifest as JSON at the attested path.
    assert "/usr/local/share/vh-tools-manifest.json" in dockerfile
    # Downloads are checksum-verified before installation.
    assert "sha256sum -c" in dockerfile
