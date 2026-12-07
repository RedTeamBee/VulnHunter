# DeepSeek Harness binding — environment for installing and running
# VulnHunter under DeepSeek Harness (dsh).
#
# Source this file (bash), then run harnesses/deepseek/install.sh:
#
#   source harnesses/deepseek/env.sh
#
# Every value can be overridden in the environment before sourcing.
# $DSH_HOME (default ~/.dsh) is DeepSeek Harness's own home variable;
# this file follows it when it is set.

_DSH_HOME_DIR="${DSH_HOME:-$HOME/.dsh}"

# DeepSeek Harness's user skills root.
export VULNHUNT_SKILLS_DIR="${VULNHUNT_SKILLS_DIR:-$_DSH_HOME_DIR/skills}"
# DeepSeek Harness has no agent-definition files (its native unit is
# the agent preset, declared in Cordis patch layers), so the core
# installer's agent copy is skipped: VULNHUNT_AGENTS_DIR stays unset.
unset VULNHUNT_AGENTS_DIR
# Where the vh launcher is written.
export VULNHUNT_BIN_DIR="${VULNHUNT_BIN_DIR:-$HOME/.local/bin}"
unset _DSH_HOME_DIR

# The recorded model seat. dsh has no --model flag: the default model
# is configured per profile (the agent-default-model plugin's
# {provider, model, reasoningEffort} in the profile's cordis.patch.yml),
# and a subagent activation can override provider/model per call. This
# file deliberately does not set VULNHUNT_MODEL: unset means the
# profile's configured default runs the hunt.

# Headless host command. The contract appends the prompt FILE path as
# the last argument; the dsh headless profile takes the task as text,
# so the binding ships a wrapper (host.sh, next to this file) that
# reads it.
_VULNHUNT_DSH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export VULNHUNT_HOST_CMD="${VULNHUNT_HOST_CMD:-$_VULNHUNT_DSH_DIR/host.sh}"
unset _VULNHUNT_DSH_DIR
