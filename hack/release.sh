#!/usr/bin/env bash
#
# Publishes a version. The Release workflow runs these steps, each in a job with
# only the permissions it needs:
#
#   release.sh plan      find the commit to release, and stop if that cannot work
#   release.sh publish   publish what is missing: image, chart, tag, GitHub release
#   release.sh verify    compare what a user gets with what was tested
#
# Nothing that exists is ever changed. People run these versions, and Flux
# deploys a chart again if its content changes under the same version. That is
# also why a release that failed half-way is finished by running it again.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

TAG="${TAG:?is not set, give it the tag to release}"
VERSION="${TAG#v}"
IMAGE="$(make -s print-IMAGE)"
CHARTS="$(make -s print-CHARTS)"
IMAGE_REPOSITORY="${IMAGE#ghcr.io/}"
CHART_REPOSITORY="${CHARTS#oci://ghcr.io/}/keyvault-certoperator"
REVISION=org.opencontainers.image.revision

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

stop() {
  echo "::error::$*" >&2
  exit 1
}

# Prints the commit the tag points to, or nothing if there is no such tag.
tag_commit() {
  git ls-remote origin "refs/tags/$TAG" "refs/tags/$TAG^{}" | tail -n 1 | cut -f 1
}

# Asks ghcr.io for a tag as somebody who is not logged in, and keeps the manifest
# in $WORKDIR/<repository>/<tag>. Only a clear "not found" counts as missing: a
# registry that is down must not look like an empty one.
exists() {
  local token status
  token="$(curl -sSf "https://ghcr.io/token?service=ghcr.io&scope=repository:$1:pull" | jq -r .token)" ||
    stop "ghcr.io does not let anybody read $1. Is the package public?"
  mkdir -p "$WORKDIR/$1"
  status="$(curl -sS -o "$WORKDIR/$1/$2" -w '%{http_code}' -H "Authorization: Bearer $token" \
    -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json" \
    "https://ghcr.io/v2/$1/manifests/$2")" || stop "ghcr.io did not answer for $1:$2."
  case "$status" in
    200) return 0 ;;
    404) return 1 ;;
    *) stop "ghcr.io answered $status for $1:$2." ;;
  esac
}

# Prints the digest of an image that exists() has found: the checksum of its manifest.
digest() {
  echo "sha256:$(sha256sum < "$WORKDIR/$IMAGE_REPOSITORY/$1" | cut -d ' ' -f 1)"
}

# Reads CHANGELOG.md and prints the section of this version.
changes() {
  awk -v heading="## $VERSION" '/^## / { found = ($0 == heading); next } found'
}

plan() {
  local commit declared name revision
  [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || stop "The tag has to look like v1.2.3, not '$TAG'."

  commit="$(tag_commit)"
  if [[ -z "$commit" ]]; then
    [[ "$GITHUB_REF" == "refs/heads/$DEFAULT_BRANCH" ]] ||
      stop "$TAG does not exist yet. Start a new version from $DEFAULT_BRANCH, not from $GITHUB_REF."
    commit="$GITHUB_SHA"
  fi

  git cat-file -e "$commit:hack/release.sh" ||
    stop "$TAG is older than this workflow, which cannot release it again."
  declared="$(git show "$commit:charts/keyvault-certoperator/Chart.yaml" | sed -n 's/^version: //p')"
  [[ "$declared" == "$VERSION" ]] ||
    stop "The chart at $commit has version $declared. Run 'make set-version VERSION=$VERSION' and merge it first."
  [[ -n "$(git show "$commit:CHANGELOG.md" | changes)" ]] ||
    stop "CHANGELOG.md at $commit has no section '## $VERSION'."

  for name in "$TAG" "$VERSION"; do
    if exists "$IMAGE_REPOSITORY" "$name"; then
      revision="$(jq -r --arg key "$REVISION" '.annotations[$key] // "an unknown commit"' \
        "$WORKDIR/$IMAGE_REPOSITORY/$name")"
      [[ "$revision" == "$commit" ]] ||
        stop "$IMAGE:$name was built from $revision, not from $commit. Re-run the failed run that built it, or release the next version."
    fi
  done

  echo "Releasing $TAG from $commit"
  echo "commit=$commit" >> "$GITHUB_OUTPUT"
}

# Gives an image one more name. It stays the same image, with the same digest.
add_name() {
  exists "$IMAGE_REPOSITORY" "$2" || docker buildx imagetools create --tag "$IMAGE:$2" "$IMAGE:$1"
}

publish() {
  local tagged draft object
  tagged="$(tag_commit)"
  [[ "${tagged:-$COMMIT}" == "$COMMIT" ]] || stop "$TAG points to $tagged, not to $COMMIT."

  echo "$GH_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
  echo "$GH_TOKEN" | bin/helm registry login ghcr.io --username "$GITHUB_ACTOR" --password-stdin

  # Flux can deploy a chart the moment it appears, so its image comes first. The
  # chart names it 0.2.0 and install.yaml v0.2.0. The name "latest" stays where it
  # is: moving it would deploy a new version wherever an old installation uses it.
  if ! exists "$IMAGE_REPOSITORY" "$TAG" && ! exists "$IMAGE_REPOSITORY" "$VERSION"; then
    docker buildx create --use
    docker buildx build --push \
      --platform linux/amd64,linux/arm64 --provenance=mode=max --sbom=true \
      --annotation "index:$REVISION=$COMMIT" \
      --annotation "index:org.opencontainers.image.version=$VERSION" \
      --annotation "index:org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
      --tag "$IMAGE:$TAG" --tag "$IMAGE:$VERSION" .
  fi
  add_name "$TAG" "$VERSION"
  add_name "$VERSION" "$TAG"

  # The next job signs it.
  exists "$IMAGE_REPOSITORY" "$TAG" || stop "$IMAGE:$TAG is missing, although it was just pushed."
  {
    echo "image=$IMAGE"
    echo "digest=$(digest "$TAG")"
  } >> "$GITHUB_OUTPUT"

  exists "$CHART_REPOSITORY" "$VERSION" ||
    bin/helm push "dist/keyvault-certoperator-$VERSION.tgz" "$CHARTS"

  # Flux can follow tags as well, so the tag waits until all it names exists.
  if [[ -z "$tagged" ]]; then
    object="$(gh api "repos/$GITHUB_REPOSITORY/git/tags" -f "tag=$TAG" -f "message=$TAG" \
      -f "object=$COMMIT" -f type=commit --jq .sha)"
    gh api "repos/$GITHUB_REPOSITORY/git/refs" -f "ref=refs/tags/$TAG" -f "sha=$object" --silent
  fi

  draft="$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" \
    --jq ".[] | select(.tag_name == \"$TAG\") | .draft")"
  case "$draft" in
    false) ;;
    true)
      # gh makes a draft, uploads the file and then publishes. An earlier run
      # stopped in between.
      gh release upload "$TAG" dist/install.yaml --clobber
      gh release edit "$TAG" --draft=false
      ;;
    "")
      release_notes > "$WORKDIR/notes.md"
      gh release create "$TAG" dist/install.yaml --verify-tag --prerelease \
        --title "$TAG" --notes-file "$WORKDIR/notes.md" --generate-notes
      ;;
    *) stop "There is more than one GitHub release for $TAG." ;;
  esac
}

release_notes() {
  # Links in the changelog are relative to the repository, and a release is not in it.
  changes < CHANGELOG.md | sed "s|](\([^):]*\))|](https://github.com/$GITHUB_REPOSITORY/blob/$TAG/\1)|g"
  cat <<EOF

## Install or upgrade

**Upgrade:** change the version to \`$VERSION\`, or \`$TAG\` where you name the Git
tag. Unless something above says otherwise, that is all. **New installation:** see the
[guide](https://github.com/$GITHUB_REPOSITORY/blob/$TAG/docs/install.md) for Flux,
Helm and kustomize.

This is marked as a pre-release because the API is still \`v1alpha1\`, and because
the automatic tests talk to a stand-in for Key Vault and not to Azure.
EOF
}

# Runs without a login, like most users. Only gh needs a token to read signatures.
verify() {
  local flags
  [[ "$(tag_commit)" == "$COMMIT" ]] || stop "$TAG does not point to $COMMIT."

  exists "$IMAGE_REPOSITORY" "$TAG" || stop "$IMAGE:$TAG is missing."
  exists "$IMAGE_REPOSITORY" "$VERSION" || stop "$IMAGE:$VERSION is missing."
  cmp "$WORKDIR/$IMAGE_REPOSITORY/$TAG" "$WORKDIR/$IMAGE_REPOSITORY/$VERSION"
  gh attestation verify "oci://$IMAGE@$(digest "$TAG")" --repo "$GITHUB_REPOSITORY" \
    --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yaml" --source-digest "$COMMIT" ||
    stop "$IMAGE:$TAG is not signed for $COMMIT. Start this workflow again, and choose the tag instead of a branch."
  docker run --rm "$IMAGE:$VERSION" --help

  # dist/ holds the files that were checked before anything was published.
  read -ra flags <<<"$(make -s print-CHART_LINT_FLAGS)"
  bin/helm template ci "$CHARTS/keyvault-certoperator" --version "$VERSION" "${flags[@]}" |
    diff dist/chart-rendered.yaml -
  curl -sSfL "https://github.com/$GITHUB_REPOSITORY/releases/download/$TAG/install.yaml" |
    diff dist/install.yaml -

  echo "$TAG is published: \`$IMAGE@$(digest "$TAG")\`" | tee -a "$GITHUB_STEP_SUMMARY"
}

case "${1:-}" in
  plan | publish | verify) "$1" ;;
  *) stop "Usage: release.sh plan | publish | verify" ;;
esac
