#!/bin/sh
# ZCode host command for the VULNHUNT_HOST_CMD contract.
#
# The contract: the caller appends the prompt FILE path as the last
# argument and reads the transcript from stdout. ZCode's headless mode
# takes the prompt as text (-p/--prompt), so this wrapper reads the file
# and passes its contents. The transcript is ZCode's stdout, unchanged.
#
# Permission mode comes from VULNHUNT_ZCODE_MODE (default yolo, the
# headless default). Set it to plan for read-only review runs.
set -eu

prompt_file="${1:?usage: host.sh <prompt-file>}"
mode="${VULNHUNT_ZCODE_MODE:-yolo}"

exec zcode -p "$(cat "$prompt_file")" --mode "$mode"
