#!/usr/bin/env bash
#
# Publishes a version. The Release workflow runs these steps, each in a job with
# only the permissions it needs:
#
#   release.sh plan      find the commit to release, and stop if that cannot work
#   release.sh build     build the image and upload it, still without a name
#   release.sh publish   publish what is missing: image names, chart, tag, GitHub release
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

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

stop() {
  echo "::error::$*" >&2
  exit 1
}

# Runs a command up to five times. For a moment, ghcr.io can answer "not found" for
# something that it has just accepted.
retry() {
  for _ in 1 2 3 4; do
    "$@" && return
    sleep 10
  done
  "$@"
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

login() {
  echo "$GH_TOKEN" | "$@" login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
}

# Reads CHANGELOG.md and prints the section of this version.
changes() {
  awk -v heading="## $VERSION" '/^## / { found = ($0 == heading); next } found'
}

plan() {
  local declared
  [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || stop "The tag has to look like v1.2.3, not '$TAG'."

  COMMIT="$(tag_commit)"
  if [[ -z "$COMMIT" ]]; then
    [[ "$GITHUB_REF" == "refs/heads/$DEFAULT_BRANCH" ]] ||
      stop "$TAG does not exist yet. Start a new version from $DEFAULT_BRANCH, not from $GITHUB_REF."
    COMMIT="$GITHUB_SHA"
  fi

  # The other jobs run the script of that commit.
  [[ "$(git show "$COMMIT:hack/release.sh")" == *$'\nbuild() {\n'* ]] ||
    stop "$TAG is older than this workflow. To run its own one again, choose the tag instead of a branch."
  declared="$(git show "$COMMIT:charts/keyvault-certoperator/Chart.yaml" | sed -n 's/^version: //p')"
  [[ "$declared" == "$VERSION" ]] ||
    stop "The chart at $COMMIT has version $declared. Run 'make set-version VERSION=$VERSION' and merge it first."
  [[ -n "$(git show "$COMMIT:CHANGELOG.md" | changes)" ]] ||
    stop "CHANGELOG.md at $COMMIT has no section '## $VERSION'."

  echo "Releasing $TAG from $COMMIT"
  echo "commit=$COMMIT" >> "$GITHUB_OUTPUT"
}

# Whoever has a token for packages can put an image under one of our names. Only the
# signature proves that this workflow built it, and from which commit.
signed() {
  gh attestation verify "oci://$IMAGE@$1" --repo "$GITHUB_REPOSITORY" \
    --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yaml" --source-digest "$COMMIT"
}

# The next job signs the digest that this prints. So it comes from the build itself, and
# never from the registry, where somebody else can put an image as well.
build() {
  local name found=""
  for name in "$TAG" "$VERSION"; do
    if exists "$IMAGE_REPOSITORY" "$name"; then
      found="$(digest "$name")"
      signed "$found" ||
        stop "$IMAGE:$name exists, and this workflow did not build it from $COMMIT. Re-run the failed run that did, or release the next version."
    fi
  done

  if [[ -z "$found" ]]; then
    [[ "$COMMIT" == "$GITHUB_SHA" ]] ||
      stop "A signature names the commit of its run, and this one runs on $GITHUB_SHA. Start it again, and choose the tag instead of a branch."
    login docker
    docker buildx create --use
    docker buildx build --platform linux/amd64,linux/arm64 --provenance=mode=max --sbom=true \
      --annotation "index:org.opencontainers.image.revision=$COMMIT" \
      --annotation "index:org.opencontainers.image.version=$VERSION" \
      --annotation "index:org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
      --output "type=image,name=$IMAGE,push-by-digest=true,name-canonical=true,push=true" \
      --metadata-file "$WORKDIR/build.json" .
    found="$(jq -er '."containerimage.digest"' "$WORKDIR/build.json")" || stop "Docker named no digest for the image."
    echo "unsigned=true" >> "$GITHUB_OUTPUT"
  fi
  {
    echo "image=$IMAGE"
    echo "digest=$found"
  } >> "$GITHUB_OUTPUT"
}

# Both names have to lead to the image that was signed.
check_names() {
  local name
  for name in "$TAG" "$VERSION"; do
    retry exists "$IMAGE_REPOSITORY" "$name" || stop "$IMAGE:$name is missing."
    [[ "$(digest "$name")" == "$DIGEST" ]] || stop "$IMAGE:$name is not the image that was signed, $DIGEST."
  done
}

publish() {
  local tagged draft object name
  tagged="$(tag_commit)"
  [[ "${tagged:-$COMMIT}" == "$COMMIT" ]] || stop "$TAG points to $tagged, not to $COMMIT."

  # The job that signs can be missing: GitHub goes on after one that ran out of time.
  retry signed "$DIGEST" || stop "$IMAGE@$DIGEST is not signed for $COMMIT."

  login docker
  login bin/helm registry

  # Flux can deploy a chart the moment it appears, so its image comes first. The
  # chart names it 0.2.0 and install.yaml v0.2.0. The name "latest" stays where it
  # is: moving it would deploy a new version wherever an old installation uses it.
  for name in "$TAG" "$VERSION"; do
    exists "$IMAGE_REPOSITORY" "$name" ||
      retry docker buildx imagetools create --tag "$IMAGE:$name" "$IMAGE@$DIGEST"
  done
  check_names

  exists "$CHART_REPOSITORY" "$VERSION" ||
    retry bin/helm push "dist/keyvault-certoperator-$VERSION.tgz" "$CHARTS"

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

# Runs without a login, like most users.
verify() {
  local flags
  [[ "$(tag_commit)" == "$COMMIT" ]] || stop "$TAG does not point to $COMMIT."

  check_names
  docker run --rm "$IMAGE:$VERSION" --help

  # dist/ holds the files that were checked before anything was published.
  read -ra flags <<<"$(make -s print-CHART_LINT_FLAGS)"
  bin/helm template ci "$CHARTS/keyvault-certoperator" --version "$VERSION" "${flags[@]}" |
    diff dist/chart-rendered.yaml -
  curl -sSfL "https://github.com/$GITHUB_REPOSITORY/releases/download/$TAG/install.yaml" |
    diff dist/install.yaml -

  echo "$TAG is published: \`$IMAGE@$DIGEST\`" | tee -a "$GITHUB_STEP_SUMMARY"
}

case "${1:-}" in
  plan | build | publish | verify) "$1" ;;
  *) stop "Usage: release.sh plan | build | publish | verify" ;;
esac
