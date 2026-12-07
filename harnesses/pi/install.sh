#!/usr/bin/env bash
# Install VulnHunter into Pi: the core skills and the vh launcher.
#
#   harnesses/pi/install.sh
#
# Honors the same variables as the core installer (see env.sh next to
# this file, which is sourced first and supplies the Pi defaults).
# Pi takes no agent-definition files from this installer, so only
# skills are installed.
set -euo pipefail

BINDING_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$BINDING_DIR/../.." && pwd)"

# shellcheck disable=SC1091
source "$BINDING_DIR/env.sh"

cd "$REPO_ROOT"
./install.sh

echo "Pi binding installed:"
echo "  skills:   $VULNHUNT_SKILLS_DIR"
echo "  vh:       $VULNHUNT_BIN_DIR/vh"
echo "Verify with: vh check-skills --root \"$VULNHUNT_SKILLS_DIR\" --source \"$REPO_ROOT\""
