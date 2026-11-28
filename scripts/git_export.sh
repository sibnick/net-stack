#!/usr/bin/env bash
# Export the Fossil repository to the Git mirror and push it to GitHub.
# Fossil is the source of truth. Never commit into the mirror.
# See AGENTS.md section 8 and the Audit-Remediation wiki.
set -euo pipefail

cd "$(dirname "$0")/.."

MIRROR="../git-mirror"
URL="git@github.com:sibnick/net-stack.git"

# Step 1: sync the Fossil repository. Warn on failure and continue.
if ! fossil sync; then
  echo "warning: fossil sync failed; exporting local history only" >&2
fi

# Step 2: export new check-ins into the mirror and push.
# The --mainbranch flag maps Fossil trunk to the Git main branch.
# The autopush URL is remembered for later plain 'fossil git export' runs.
fossil git export "$MIRROR" --mainbranch main --autopush "$URL"

# Step 3: repair mirror reporting. fossil git export does not update the
# mirror index or refs/remotes/origin/*, so git status and git branch -vv
# would report stale state without these commands.
git -C "$MIRROR" remote get-url origin >/dev/null 2>&1 || \
  git -C "$MIRROR" remote add origin "$URL"
git -C "$MIRROR" fetch -q origin
git -C "$MIRROR" reset -q
git -C "$MIRROR" checkout -- .

# Step 4: print the mirror status.
fossil git status