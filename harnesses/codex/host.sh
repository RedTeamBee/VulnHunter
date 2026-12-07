#!/bin/sh
# Codex host command for the VULNHUNT_HOST_CMD contract.
#
# The contract: the caller appends the prompt FILE path as the last
# argument and reads the transcript from stdout. `codex exec` takes the
# prompt as a text argument, so this wrapper reads the file and passes
# its contents. The transcript is Codex's stdout, unchanged.
#
# The sandbox policy comes from VULNHUNT_CODEX_SANDBOX (default
# workspace-write). Set it to read-only for review runs. When
# VULNHUNT_MODEL is set it is passed as the exec model (-m).
set -eu

prompt_file="${1:?usage: host.sh <prompt-file>}"
sandbox="${VULNHUNT_CODEX_SANDBOX:-workspace-write}"

if [ -n "${VULNHUNT_MODEL:-}" ]; then
    exec codex exec --sandbox "$sandbox" --skip-git-repo-check -m "$VULNHUNT_MODEL" "$(cat "$prompt_file")"
fi
exec codex exec --sandbox "$sandbox" --skip-git-repo-check "$(cat "$prompt_file")"
