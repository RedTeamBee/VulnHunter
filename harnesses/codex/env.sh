# Codex binding — environment for installing and running VulnHunter under
# the Codex CLI.
#
# Source this file (bash), then run harnesses/codex/install.sh:
#
#   source harnesses/codex/env.sh
#
# Every value can be overridden in the environment before sourcing.

# Codex's user skills root.
export VULNHUNT_SKILLS_DIR="${VULNHUNT_SKILLS_DIR:-$HOME/.codex/skills}"
# Codex has no user-level agent-definition directory this installer writes
# to (its custom-agent format is separate), so the core installer's agent
# copy is skipped: VULNHUNT_AGENTS_DIR stays unset.
unset VULNHUNT_AGENTS_DIR
# Where the vh launcher is written.
export VULNHUNT_BIN_DIR="${VULNHUNT_BIN_DIR:-$HOME/.local/bin}"

# The recorded model seat. The binding's host command passes
# VULNHUNT_MODEL to `codex exec` as -m when it is set; per-role seats
# (VULNHUNT_MODEL_HUNT and friends) are selected per invocation the same
# way. This file deliberately does not set it: unset means the model in
# your Codex configuration runs the hunt.

# Headless host command. The contract appends the prompt FILE path as
# the last argument; `codex exec` takes the prompt as text, so the
# binding ships a wrapper (host.sh, next to this file) that reads it.
_VULNHUNT_CODEX_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export VULNHUNT_HOST_CMD="${VULNHUNT_HOST_CMD:-$_VULNHUNT_CODEX_DIR/host.sh}"
unset _VULNHUNT_CODEX_DIR

# Sandbox policy for headless runs via host.sh: read-only,
# workspace-write, or danger-full-access. Use read-only for review runs.
export VULNHUNT_CODEX_SANDBOX="${VULNHUNT_CODEX_SANDBOX:-workspace-write}"
