# Pi binding — environment for installing and running VulnHunter under
# the Pi coding agent.
#
# Source this file (bash), then run harnesses/pi/install.sh:
#
#   source harnesses/pi/env.sh
#
# Every value can be overridden in the environment before sourcing.

# Pi's user skills root (inside Pi's agent directory).
export VULNHUNT_SKILLS_DIR="${VULNHUNT_SKILLS_DIR:-$HOME/.pi/agent/skills}"
# Pi has no agent-definition files (subagent behaviour is extension
# territory upstream), so the core installer's agent copy is skipped:
# VULNHUNT_AGENTS_DIR stays unset.
unset VULNHUNT_AGENTS_DIR
# Where the vh launcher is written.
export VULNHUNT_BIN_DIR="${VULNHUNT_BIN_DIR:-$HOME/.local/bin}"

# The recorded model seat. The binding's host command passes
# VULNHUNT_MODEL to `pi --print` as --model when it is set (Pi accepts a
# provider/id or a fuzzy id/name); per-role seats (VULNHUNT_MODEL_HUNT
# and friends) are selected per invocation the same way. This file
# deliberately does not set it: unset means Pi's configured default
# model (defaultProvider/defaultModel in ~/.pi/agent/settings.json).

# Headless host command. The contract appends the prompt FILE path as
# the last argument; Pi's print mode takes the prompt as text, so the
# binding ships a wrapper (host.sh, next to this file) that reads it.
_VULNHUNT_PI_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export VULNHUNT_HOST_CMD="${VULNHUNT_HOST_CMD:-$_VULNHUNT_PI_DIR/host.sh}"
unset _VULNHUNT_PI_DIR
