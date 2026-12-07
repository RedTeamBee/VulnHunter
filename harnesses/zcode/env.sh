# ZCode binding — environment for installing and running VulnHunter under ZCode.
#
# Source this file (bash), then run harnesses/zcode/install.sh:
#
#   source harnesses/zcode/env.sh
#
# Every value can be overridden in the environment before sourcing.

# ZCode's user skills root (first user-level root in ZCode's discovery order).
export VULNHUNT_SKILLS_DIR="${VULNHUNT_SKILLS_DIR:-$HOME/.zcode/skills}"
# ZCode's user subagent directory.
export VULNHUNT_AGENTS_DIR="${VULNHUNT_AGENTS_DIR:-$HOME/.zcode/agents}"
# Where the vh launcher is written.
export VULNHUNT_BIN_DIR="${VULNHUNT_BIN_DIR:-$HOME/.local/bin}"

# The recorded model seat. ZCode's CLI takes no --model flag: the session
# model is chosen in ZCode itself, and the per-role seats are pinned in
# the subagent definitions under harnesses/zcode/agents/. This variable
# records the default seat for the manifest and benchmark state.
export VULNHUNT_MODEL="${VULNHUNT_MODEL:-glm-5.3}"

# Headless host command. The contract appends the prompt FILE path as the
# last argument; ZCode's headless mode takes prompt text, so the binding
# ships a wrapper (host.sh, next to this file) that reads the file.
_VULNHUNT_ZCODE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export VULNHUNT_HOST_CMD="${VULNHUNT_HOST_CMD:-$_VULNHUNT_ZCODE_DIR/host.sh}"
unset _VULNHUNT_ZCODE_DIR

# Permission mode for headless runs via host.sh: build, edit, plan, yolo,
# or guarded. Use plan for read-only review runs.
export VULNHUNT_ZCODE_MODE="${VULNHUNT_ZCODE_MODE:-yolo}"
