#!/usr/bin/env bash
# Open or update the pull request that proposes changed files, on a branch of its own.
#
#   propose.sh BRANCH TITLE MARKER BODY_FILE FILE...
#
# The files are changed in the checkout of main already. MARKER identifies the
# proposal: one with the same marker is never opened twice, even after a person
# closed it. Runs with write permissions, so it never executes what it proposes.
set -euo pipefail
branch=$1 title=$2 marker=$3 body=$4
shift 4
# Only this repository's own pull requests from the bot count: a fork can
# open one from a branch of the same name.
ours='.[] | select((.isCrossRepository | not) and (.author.login | ltrimstr("app/")) == "github-actions")'
# Read in full first: grep -q would end the pipe early, which pipefail can take for no match.
proposed=$(gh pr list --state all --head "$branch" --json body,isCrossRepository,author --jq "$ours | .body")
if grep -qF "$marker" <<< "$proposed"; then
  echo "Already proposed: $marker"
  exit 0
fi
if git ls-remote --exit-code --heads origin "$branch" > /dev/null; then
  authors=$(gh api "repos/$GITHUB_REPOSITORY/compare/main...$branch" --jq '.commits[].commit.author.email')
  if [ -n "$authors" ] && grep -qvx '41898282+github-actions\[bot\]@users.noreply.github.com' <<< "$authors"; then
    echo "::warning::$branch has commits by people; it is left alone."
    exit 0
  fi
fi
git switch --quiet -C "$branch"
git config user.name 'github-actions[bot]'
git config user.email '41898282+github-actions[bot]@users.noreply.github.com'
git commit --quiet -m "$title" -- "$@"
git push --quiet --force origin "$branch"
printf '\n<!-- %s -->\n' "$marker" >> "$body"
number=$(gh pr list --state open --head "$branch" --json number,isCrossRepository,author \
  --jq "[$ours | .number][0] // empty")
if [ -n "$number" ]; then
  gh pr edit "$number" --body-file "$body"
else
  gh pr create --base main --head "$branch" --title "$title" --body-file "$body"
fi
# Pull requests and pushes made with this token start no workflow.
gh workflow run Update.yml --ref "$branch"
