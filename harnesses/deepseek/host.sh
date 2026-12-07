#!/bin/sh
# DeepSeek Harness host command for the VULNHUNT_HOST_CMD contract.
#
# The contract: the caller appends the prompt FILE path as the last
# argument and reads the transcript from stdout. The dsh headless
# profile takes the task as a text argument, prints only the final
# text on stdout, and exits 0 when the run completes (1 otherwise) —
# so this wrapper reads the file and passes its contents, and the
# exit code passes through.
#
# The headless profile's workspace is the invoking directory (dsh has
# no --cwd flag), which is the directory vh host is run from.
# Permissions default to the workspace-write preset; dsh's own
# DSH_PERMISSION_MODE variable and the --permission-mode flag select
# a different preset for review-only runs.
set -eu

prompt_file="${1:?usage: host.sh <prompt-file>}"

exec dsh --profile headless "$(cat "$prompt_file")"
