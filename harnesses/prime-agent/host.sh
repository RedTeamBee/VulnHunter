#!/bin/sh
# Prime Agent host command for the VULNHUNT_HOST_CMD contract.
#
# The contract: the caller appends the prompt FILE path as the last
# argument and reads the transcript from stdout. Prime Agent's print
# mode (-p/--print) takes the prompt as a text argument and writes the
# run's output to stdout, so this wrapper reads the file and passes
# its contents.
#
# Model selection is Prime Agent's own configuration (settings.json:
# defaultProvider / defaultModel / subagentDefaultModel); the wrapper
# deliberately passes no model flag.
#
# Prime Agent is not a sandbox: run unattended hunts against a clone
# or a fully committed checkout.
set -eu

prompt_file="${1:?usage: host.sh <prompt-file>}"

exec prime-agent -p "$(cat "$prompt_file")"
