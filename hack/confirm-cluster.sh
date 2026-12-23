#!/usr/bin/env bash
#
# Stops a command that can damage a live cluster, unless kubectl points at a
# cluster on this machine. Any other cluster has to be named: CLUSTER=<context>.
#
# Usage: confirm-cluster.sh <command> [--unused]
#   --unused   also stop if the cluster holds certsync resources that the
#              end-to-end suite did not create
set -euo pipefail

COMMAND="$1"
KUBECTL="${KUBECTL:-kubectl}"
context=""
server=""

refuse() {
  echo "Not running '$COMMAND': $1."
  echo "  kubeconfig: ${KUBECONFIG:-the default of $KUBECTL}"
  echo "  context:    ${context:-none}"
  echo "  server:     ${server:-none}"
  if [[ -n "$context" ]]; then
    echo "If you really mean this cluster, run it again with CLUSTER=$context"
  fi
  exit 1
} >&2

context="$($KUBECTL config current-context)" || refuse "kubectl has no current context"
server="$($KUBECTL config view --minify -o jsonpath='{.clusters[0].cluster.server}')" ||
  refuse "its API server is unknown"

if [[ -n "${CLUSTER:-}" ]]; then
  [[ "$CLUSTER" == "$context" ]] || refuse "CLUSTER=$CLUSTER is not the current context"
  exit 0
fi

host="${server#*://}"
host="${host%%/*}"
if ! [[ "$host" =~ ^(localhost|127(\.[0-9]+){3}|0\.0\.0\.0|\[::1\]|kubernetes\.docker\.internal)(:[0-9]+)?$ ]]; then
  refuse "its API server is not on this machine"
fi

# A tunnel to a private cluster looks local too, so the nodes have a say. Cloud
# providers fill in providerID. k3s, kind and minikube use their own scheme, and
# every other local cluster leaves it empty.
providers="$($KUBECTL get nodes --request-timeout=10s \
  -o jsonpath='{range .items[*]}{.spec.providerID}{"\n"}{end}')" ||
  refuse "its nodes cannot be listed, so this may be a tunnel to another cluster"
if grep -qvE '^((k3s|kind|minikube)://.*)?$' <<<"$providers"; then
  refuse "its nodes belong to a cloud provider"
fi

if [[ "${2:-}" == "--unused" ]]; then
  kinds="$($KUBECTL get crd -o name | sed -n 's|^.*/\(.*\.certsync\.vileend\.io\)$|\1|p' | paste -sd, -)" ||
    refuse "its CRDs cannot be listed"
  if [[ -n "$kinds" ]]; then
    objects="$($KUBECTL get "$kinds" -A --no-headers \
      -o custom-columns=NAMESPACE:.metadata.namespace,NAME:.metadata.name)" ||
      refuse "its certsync resources cannot be listed"
    # The suite names its policies e2e-*. The rest is in its own namespaces.
    others="$(grep -vE '^$|^<none> +e2e-|^e2e-(certs|apps) ' <<<"$objects" || true)"
    if [[ -n "$others" ]]; then
      refuse "it holds $(wc -l <<<"$others" | tr -d ' ') certsync resource(s) of its own"
    fi
  fi
fi
