#!/bin/sh
# Pi host command for the VULNHUNT_HOST_CMD contract.
#
# The contract: the caller appends the prompt FILE path as the last
# argument and reads the transcript from stdout. Pi's print mode takes
# the prompt as a text argument and writes the final assistant text to
# stdout, so this wrapper reads the file and passes its contents.
# --no-session keeps batch runs from persisting session state.
#
# When VULNHUNT_MODEL is set it is passed as --model (a provider/id or
# fuzzy id/name); otherwise Pi's configured default model runs.
set -eu

prompt_file="${1:?usage: host.sh <prompt-file>}"

if [ -n "${VULNHUNT_MODEL:-}" ]; then
    exec pi --print --no-session --model "$VULNHUNT_MODEL" "$(cat "$prompt_file")"
fi
exec pi --print --no-session "$(cat "$prompt_file")"
