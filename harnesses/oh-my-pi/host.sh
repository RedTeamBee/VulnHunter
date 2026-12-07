#!/bin/sh
# Oh My Pi host command for the VULNHUNT_HOST_CMD contract.
#
# The contract: the caller appends the prompt FILE path as the last
# argument and reads the transcript from stdout. Oh My Pi's print mode
# (-p) takes the prompt as a text argument and prints the answer to
# stdout, so this wrapper reads the file and passes its contents.
#
# When VULNHUNT_MODEL is set it is passed as --model (a bare name or a
# provider/id); otherwise Oh My Pi's configured default model runs.
# Unattended runs rely on Oh My Pi's approval configuration
# (tools.approvalMode defaults to yolo); set it to a stricter mode in
# ~/.omp/agent/config.yml for review-only deployments.
set -eu

prompt_file="${1:?usage: host.sh <prompt-file>}"

if [ -n "${VULNHUNT_MODEL:-}" ]; then
    exec omp -p --model "$VULNHUNT_MODEL" "$(cat "$prompt_file")"
fi
exec omp -p "$(cat "$prompt_file")"
