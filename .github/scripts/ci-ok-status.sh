#!/usr/bin/env bash
# Require the aggregate check from the branch's push workflow for this SHA.
set -euo pipefail

repo=${1:?Usage: ci-ok-status.sh OWNER/REPO SHA [sandbox|develop]}
sha=${2:?Usage: ci-ok-status.sh OWNER/REPO SHA [sandbox|develop]}
branch=${3:-develop}
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "Expected a full commit SHA." >&2; exit 1; }
[[ "$branch" == sandbox || "$branch" == develop ]] || { echo "Expected sandbox or develop." >&2; exit 1; }
actions="repos/$repo/actions"

run="$(gh api --hostname github.com -X GET "$actions/workflows/test.yml/runs" \
    -f "branch=$branch" -f event=push -f "head_sha=$sha" -F per_page=1 |
    jq -c --arg sha "$sha" --arg branch "$branch" '
        .workflow_runs[0] |
        select(.head_sha == $sha and .head_branch == $branch and .event == "push")
    ')"
[[ -n "$run" ]] || {
    echo "No Test push on $branch for $sha. Check https://github.com/$repo/actions/workflows/test.yml" >&2
    exit 1
}
read -r id attempt url < <(jq -r '[.id, .run_attempt, .html_url] | @tsv' <<<"$run")
[[ "$id" =~ ^[0-9]+$ && "$attempt" =~ ^[1-9][0-9]*$ && -n "$url" ]] ||
    { echo "Incomplete Test run metadata for $sha." >&2; exit 1; }

verdict="$(gh api --hostname github.com --paginate --slurp "$actions/runs/$id/attempts/$attempt/jobs?per_page=100" |
    jq -r '[.[].jobs[] | select(.name == "CI OK")] |
        if length == 0 then "missing"
        elif length != 1 then "ambiguous"
        elif .[0].status != "completed" then "pending"
        else .[0].conclusion // "missing" end')"
if [[ "$verdict" != success ]]; then
    echo "CI OK is $verdict for $sha on $branch ($url). Wait for CI or rerun the failed jobs." >&2
    exit 1
fi
echo "CI OK passed for $sha on $branch ($url)."
