#!/usr/bin/env bash
#
# Decides about a pull request from Dependabot. Either GitHub merges it as soon as
# the required checks pass, or it waits for a person and is assigned to the owner,
# because nobody notices one that simply stays open.
#
# Only what is listed here merges by itself. Everything else waits, including
# whatever Dependabot learns to update one day.
#
# dependabot-automerge.yaml sets PR, HEAD, ECOSYSTEM and UPDATE_TYPE.
set -euo pipefail

PULL="repos/$GITHUB_REPOSITORY/pulls/$PR"
URL="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/pull/$PR"

# This pull request may have been fine to merge before Dependabot changed it. That
# decision has to go first: if anything below fails, nobody has looked at the change.
if [[ "$(gh api "$PULL" --jq '.auto_merge != null')" != "false" ]]; then
  gh pr merge --disable-auto "$URL"
fi

reasons=""
hold() { reasons+=" $*"; }

# A new digest for the same version of an image has no type.
if ! [[ "$ECOSYSTEM:$UPDATE_TYPE" =~ ^(docker:|(docker|go_modules|terraform):version-update:semver-(minor|patch))$ ]]; then
  hold "Updates of the kind '$ECOSYSTEM:$UPDATE_TYPE' do not merge by themselves."
fi

# Dependabot only names the modules it was asked to raise. A new cert-manager can
# bring a new controller-runtime along, so this looks at the changed lines of every
# go.mod. Each one stands behind the name of its file.
lines="$(gh api --paginate "$PULL/files" --jq '
  .[] | select(.filename | test("(^|/)go[.]mod$")) |
  .filename + " " + ((.patch // "?") | split("\n")[])')"
if [[ "$lines" == *"go.mod ?"* ]]; then
  hold "GitHub does not show what changes in go.mod."
fi

# Prints the version of a module that a go.mod loses (-) or gets (+).
version() {
  awk -v sign="$1" -v file="$2" -v module="$3" \
    '$1 == file && ($2 == sign || $2 == sign "require") && $3 == module { print $4 }' <<<"$lines"
}

# Both are below 1.0, where a new minor may behave differently. The first runs
# every controller, the second writes the file that Key Vault imports.
for module in sigs.k8s.io/controller-runtime software.sslmate.com/src/go-pkcs12; do
  before="$(version - go.mod "$module")"
  after="$(version + go.mod "$module")"
  if [[ "${before%.*}" != "${after%.*}" ]]; then
    hold "It changes $module from ${before:-nothing} to ${after:-nothing}."
  fi
done

# controller-gen writes its version into the CRDs we ship. The checks stay red
# until somebody has generated them again and has read what else changed.
after="$(version + tools/go.mod sigs.k8s.io/controller-tools)"
if [[ -n "$after" ]]; then
  hold "Run 'make helm-manifests generate' with controller-gen $after, and read what changes in the CRDs."
fi

if [[ -z "$reasons" ]]; then
  # Only the commit that was looked at, and not a later one.
  gh pr merge --auto --merge --match-head-commit "$HEAD" "$URL"
else
  echo "This waits for a person.$reasons" | tee -a "$GITHUB_STEP_SUMMARY"
  gh api "repos/$GITHUB_REPOSITORY/issues/$PR/assignees" -f "assignees[]=$GITHUB_REPOSITORY_OWNER" --silent
fi
