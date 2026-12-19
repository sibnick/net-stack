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

# Step 3: verify tags (ticket a213ab93d4). A batch export can skip a
# fossil tag attached in the same run as the tagged check-in. An
# incremental export does convert a tag attached later. Find fossil
# tags with no git tag, re-attach them with cancel plus add, and
# export once more.
git_tags="$(git -C "$MIRROR" tag -l)"
missing=""
while IFS= read -r tag; do
    [ -n "$tag" ] || continue
    case $'\n'"$git_tags"$'\n' in
        *$'\n'"${tag}"$'\n'*) ;;
        *) missing="${missing} ${tag}" ;;
    esac
done < <(fossil tag list)

if [ -n "${missing}" ]; then
    echo "tags missing in the mirror:${missing}; re-attaching" >&2
    for tag in ${missing}; do
        rev="$(fossil sql --readonly \
"SELECT uuid FROM blob WHERE rid=(SELECT rid FROM tagxref WHERE tagid=(SELECT tagid FROM tag WHERE tagname='sym-${tag}') AND tagtype=1 LIMIT 1);")"
        if [ -z "${rev}" ]; then
            echo "warning: no check-in found for tag ${tag}" >&2
            continue
        fi
        fossil tag cancel "${tag}" "${rev}"
        fossil tag add "${tag}" "${rev}"
    done
    fossil git export "$MIRROR"
    git_tags="$(git -C "$MIRROR" tag -l)"
    for tag in ${missing}; do
        case $'\n'"$git_tags"$'\n' in
            *$'\n'"${tag}"$'\n'*) echo "tag ${tag} exported" ;;
            *) echo "warning: tag ${tag} still missing after re-export" >&2 ;;
        esac
    done
fi

# Step 4: repair mirror reporting. fossil git export does not update the
# mirror index or refs/remotes/origin/*, so git status and git branch -vv
# would report stale state without these commands.
git -C "$MIRROR" remote get-url origin >/dev/null 2>&1 || \
  git -C "$MIRROR" remote add origin "$URL"
git -C "$MIRROR" fetch -q origin
git -C "$MIRROR" reset -q
git -C "$MIRROR" checkout -- .

# Step 5: print the mirror status.
fossil git status