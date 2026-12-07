#!/usr/bin/env bash
# Install VulnHunter into ZCode: core skills + the operator agent, then
# this binding's role subagents.
#
#   harnesses/zcode/install.sh
#
# Honors the same variables as the core installer (see env.sh next to
# this file, which is sourced first and supplies the ZCode defaults).
set -euo pipefail

BINDING_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$BINDING_DIR/../.." && pwd)"

# shellcheck disable=SC1091
source "$BINDING_DIR/env.sh"

cd "$REPO_ROOT"
./install.sh

# Role subagents for the hunt/verify/build/sweep seats. The core
# installer has already placed the operator agent (agents/vulnhunter.md)
# in the same directory.
mkdir -p "$VULNHUNT_AGENTS_DIR"
cp "$BINDING_DIR"/agents/*.md "$VULNHUNT_AGENTS_DIR/"

echo "ZCode binding installed:"
echo "  skills:   $VULNHUNT_SKILLS_DIR"
echo "  agents:   $VULNHUNT_AGENTS_DIR (vulnhunter operator + vulnhunt-* roles)"
echo "  vh:       $VULNHUNT_BIN_DIR/vh"
echo "Verify with: vh check-skills --root \"$VULNHUNT_SKILLS_DIR\" --source \"$REPO_ROOT\""
