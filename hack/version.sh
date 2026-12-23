#!/usr/bin/env bash
#
# The version stands in the chart, in the kustomize manifests and in every
# install example. This is the one place that knows where.
#
# Usage: version.sh print          the version Chart.yaml declares
#        version.sh set <x.y.z>    write a version everywhere
#        version.sh check          fail if a place disagrees with Chart.yaml
#        version.sh newest         the newest release
#        version.sh upgrade-from   the releases an upgrade is tested from
set -euo pipefail
cd "$(dirname "$0")/.."

CHART=charts/keyvault-certoperator/Chart.yaml
FILES=(
  "$CHART"
  config/manager/kustomization.yaml
  README.md
  docs/*.md
  terraform/README.md
  terraform/examples/aks/variables.tf
)

VERSION='[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?'
# A version is replaced only behind one of these. A sentence that names an older
# release keeps it.
BEHIND='^version: |^appVersion: "|^ +version: "?|^ +tag: "?v?'
BEHIND+='|[?]ref=v|--version |releases/download/v|version += "|^  default += "'

current() { sed -nE "s/^version: ($VERSION)\$/\1/p" "$CHART" | grep .; }

# Prints a file as it looks with the given version. newTag is replaced whatever
# it holds, because "make deploy" and "make build-installer" write to it.
with_version() {
  sed -E -e "s#($BEHIND)$VERSION#\1$1#g" -e "s#^( +newTag: ).*#\1v$1#" "$2"
}

# Prints the tags of all releases.
releases() {
  local tags
  tags="$(git ls-remote --tags --refs origin 'v*')"
  sed -nE 's#.*/(v[0-9]+\.[0-9]+\.[0-9]+)$#\1#p' <<<"$tags"
}

case "${1:-}" in
  print)
    current
    ;;
  set)
    if ! [[ "${2:-}" =~ ^$VERSION$ ]]; then
      echo "Not a version: '${2:-}'. Give it as x.y.z, without a v." >&2
      exit 1
    fi
    for file in "${FILES[@]}"; do
      # The dot keeps the newlines at the end, which $( ) would drop.
      changed="$(with_version "$2" "$file" && echo .)"
      printf '%s' "${changed%.}" > "$file"
    done
    ;;
  check)
    version="$(current)"
    status=0
    for file in "${FILES[@]}"; do
      with_version "$version" "$file" | diff -u --label "$file" --label "$file" "$file" - || status=1
    done
    if [[ "$status" != 0 ]]; then
      echo "Chart.yaml declares $version, the places above do not. Run: make set-version VERSION=$version" >&2
    fi
    exit "$status"
    ;;
  newest)
    releases | sort -V | tail -n 1 | grep .
    ;;
  upgrade-from)
    version="$(current)"
    # The oldest one we promise it for, and the one before this version.
    {
      echo v0.1.3
      releases | sort -V - <(echo "v$version") | sed "/^v$version\$/,\$d" | tail -n 1
    } | sort -uV
    ;;
  *)
    echo "Usage: version.sh print | set <x.y.z> | check | newest | upgrade-from" >&2
    exit 1
    ;;
esac
