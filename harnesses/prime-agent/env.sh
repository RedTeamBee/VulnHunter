# Prime Agent binding — environment for installing and running
# VulnHunter under Prime Intellect's Prime Agent.
#
# Source this file (bash), then run harnesses/prime-agent/install.sh:
#
#   source harnesses/prime-agent/env.sh
#
# Every value can be overridden in the environment before sourcing.
# Prime Agent's agent directory can be relocated with its own
# PRIME_AGENT_CODING_AGENT_DIR variable; this file follows it when set.

_PRIME_AGENT_DIR="${PRIME_AGENT_CODING_AGENT_DIR:-$HOME/.prime/agent}"

# Prime Agent's global skills root.
export VULNHUNT_SKILLS_DIR="${VULNHUNT_SKILLS_DIR:-$_PRIME_AGENT_DIR/skills}"
# Prime Agent keeps subagents as runtime state, not on-disk definition
# files, so the core installer's agent copy is skipped:
# VULNHUNT_AGENTS_DIR stays unset.
unset VULNHUNT_AGENTS_DIR
# Where the vh launcher is written.
export VULNHUNT_BIN_DIR="${VULNHUNT_BIN_DIR:-$HOME/.local/bin}"
unset _PRIME_AGENT_DIR

# The recorded model seat. Prime Agent's default model lives in its
# settings.json (defaultProvider / defaultModel, with
# subagentDefaultModel for subagents) and custom providers in
# models.json; the binding's host command passes no model flag, so
# VULNHUNT_MODEL here only records the seat for the manifest and
# benchmark state. This file deliberately does not set it.

# Headless host command. The contract appends the prompt FILE path as
# the last argument; Prime Agent's print mode takes the prompt as
# text, so the binding ships a wrapper (host.sh, next to this file)
# that reads it.
_VULNHUNT_PRIME_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export VULNHUNT_HOST_CMD="${VULNHUNT_HOST_CMD:-$_VULNHUNT_PRIME_DIR/host.sh}"
unset _VULNHUNT_PRIME_DIR
