#!/usr/bin/env bash
# ==============================================================================
# Point every GitHub link in this project at YOUR repository.
#
#   bash set-repo.sh <github-user>/<repo-name>      e.g.  bash set-repo.sh rahim123/dhrubotara-pki
#
# Why: README.md, the website/ command generator and the report contain
# "github.com/<owner>/<repo>" and "raw.githubusercontent.com/<owner>/<repo>/main/..."
# links. The one-line installers download scripts from those links, so they must
# point at the repository that holds THIS version of the code.
# Run it once, before your first push. Safe to run again with a new name.
# ==============================================================================
set -euo pipefail
NEW="${1:-}"
[[ "$NEW" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "usage: bash set-repo.sh <github-user>/<repo-name>"; exit 1; }
cd "$(dirname "${BASH_SOURCE[0]}")"
STATE=.repo-name
OLD="$(cat "$STATE" 2>/dev/null || echo "Pulok-Akibuzzaman/acme-pki-infrastructure")"
[[ "$OLD" == "$NEW" ]] && { echo "Already set to $NEW"; exit 0; }
FILES=$(grep -rIl --exclude-dir=.git --exclude="$STATE" --exclude="set-repo.sh" -F "$OLD" . || true)
[[ -z "$FILES" ]] && { echo "No links to $OLD found"; echo "$NEW" > "$STATE"; exit 0; }
for f in $FILES; do
    sed -i.bak "s#${OLD//./\\.}#${NEW}#g" "$f" && rm -f "$f.bak"
    echo "updated: $f"
done
echo "$NEW" > "$STATE"
echo "All links now point to https://github.com/$NEW (branch: main)"
