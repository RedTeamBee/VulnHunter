# Oh My Pi binding — environment for installing and running VulnHunter
# under Oh My Pi (omp).
#
# Source this file (bash), then run harnesses/oh-my-pi/install.sh:
#
#   source harnesses/oh-my-pi/env.sh
#
# Every value can be overridden in the environment before sourcing.

# Oh My Pi's user skills root (inside its agent directory).
export VULNHUNT_SKILLS_DIR="${VULNHUNT_SKILLS_DIR:-$HOME/.omp/agent/skills}"
# Oh My Pi's user agent-definition directory.
export VULNHUNT_AGENTS_DIR="${VULNHUNT_AGENTS_DIR:-$HOME/.omp/agent/agents}"
# Where the vh launcher is written.
export VULNHUNT_BIN_DIR="${VULNHUNT_BIN_DIR:-$HOME/.local/bin}"

# The recorded model seat. The binding's host command passes
# VULNHUNT_MODEL to `omp -p` as --model when it is set. The per-role
# seats are expressed through Oh My Pi's own model roles (modelRoles in
# ~/.omp/agent/config.yml): the binding's agent definitions reference
# the @task, @slow, and @smol roles, and docs/harnesses/oh-my-pi.md
# shows the role mapping to merge. This file deliberately does not set
# VULNHUNT_MODEL: unset means Oh My Pi's configured default runs.

# Headless host command. The contract appends the prompt FILE path as
# the last argument; Oh My Pi's print mode takes the prompt as text, so
# the binding ships a wrapper (host.sh, next to this file) that reads it.
_VULNHUNT_OMP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export VULNHUNT_HOST_CMD="${VULNHUNT_HOST_CMD:-$_VULNHUNT_OMP_DIR/host.sh}"
unset _VULNHUNT_OMP_DIR
