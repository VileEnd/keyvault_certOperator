#!/usr/bin/env bash
#
# Runs the end-to-end suite against a real Kubernetes cluster.
#
# The operator under test is given nothing but a token for its own
# ServiceAccount, bound to the ClusterRole this repo generates. That is the
# point of the exercise: envtest reconcilers run with admin credentials, so a
# missing RBAC rule is invisible there and only appears in production.
#
# Usage:
#   test/e2e/run.sh                  # the current kubectl context, if it is local
#   CLUSTER=<context> test/e2e/run.sh   # any other cluster has to be named
#   test/e2e/run.sh cleanup          # only remove what earlier runs left behind
#   E2E_UPGRADE_FROM="v0.1.3" test/e2e/run.sh
#                                    # also upgrade from these releases, taken
#                                    # out of their images with docker
#   E2E_RELEASED_DIR=/some/dir test/e2e/run.sh
#                                    # the same with programs that are already
#                                    # there, as /some/dir/<version>/manager
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

export KUBECTL="${KUBECTL:-kubectl}"
NAMESPACE="${E2E_NAMESPACE:-keyvault-certoperator-e2e}"
SA="${E2E_SERVICE_ACCOUNT:-keyvault-certoperator}"

# The fake Key Vault answers on a real *.vault.azure.net name over port 443, so
# that the SDK's challenge-resource verification is exercised rather than
# disabled. Both names have to resolve to loopback.
HOSTS_LINES="127.0.0.1 e2e-fake.vault.azure.net
127.0.0.1 login.microsoftonline.com"

# Left behind, the second line breaks every Azure sign-in on this machine. The
# file is rewritten in place, because in a container it is often a mount.
unmap_hosts() {
  local rest
  if [[ "${E2E_SKIP_HOSTS:-0}" == "1" ]]; then return; fi
  if grep -qxF "$HOSTS_LINES" /etc/hosts && rest="$(grep -vxF "$HOSTS_LINES" /etc/hosts)"; then
    printf '%s\n' "$rest" > /etc/hosts
  fi
}

# Removes what the suite created and nothing else: its policies are named e2e-*,
# everything else is in its own namespaces.
#
# Deletion is issued without --wait and the finalizers are then stripped by
# hand. The operator's finalizer can only be removed by the operator, so a
# blocking delete would hang here: nothing is running yet to release it. The
# same applies when uninstalling for real -- delete the resources while the
# operator is still running, or strip the finalizers as below.
clear_cluster() {
  local ns name
  local strip='{"metadata":{"finalizers":null}}'

  for name in $($KUBECTL get wildcardcertificatepolicies -o name 2>/dev/null | grep '/e2e-' || true); do
    $KUBECTL delete "$name" --wait=false >/dev/null 2>&1 || true
    $KUBECTL patch "$name" --type=merge -p "$strip" >/dev/null 2>&1 || true
  done

  $KUBECTL delete namespace e2e-certs e2e-apps --ignore-not-found --wait=false >/dev/null
  for ns in e2e-certs e2e-apps; do
    for name in $($KUBECTL get keyvaultcertificatesyncs -n "$ns" -o name 2>/dev/null || true); do
      $KUBECTL patch "$name" -n "$ns" --type=merge -p "$strip" >/dev/null 2>&1 || true
    done
    $KUBECTL wait --for=delete "namespace/$ns" --timeout=120s >/dev/null
  done
}

WORKDIR="$(mktemp -d)"
on_exit() {
  # A closed terminal sends its signal twice, and the second one would end this.
  trap '' HUP INT TERM
  rm -rf "$WORKDIR"
  unmap_hosts || true
}
trap on_exit EXIT
trap 'on_exit; exit 1' HUP INT TERM

# Everything below uses this copy, the tests included, unless KUBECTL names a file
# of its own. That ties the check to the cluster that changes: kubectl and the tests
# may have different default files, and somebody may switch the current context
# while this runs.
$KUBECTL config view --minify --raw --flatten > "$WORKDIR/copy-of-your-kubeconfig" || true
export KUBECONFIG="$WORKDIR/copy-of-your-kubeconfig"

if [[ "${1:-}" == "cleanup" ]]; then
  hack/confirm-cluster.sh "the end-to-end clean-up"
  clear_cluster
  $KUBECTL delete namespace "$NAMESPACE" --ignore-not-found
  $KUBECTL delete clusterrolebinding "${SA}-e2e" --ignore-not-found
  unmap_hosts # Here a failure counts. On exit it does not.
  exit 0
fi

# The suite installs its own cert-manager and Gateway API CRDs over whatever is
# there, and its operator acts on every policy in the cluster.
hack/confirm-cluster.sh "the end-to-end suite" --unused

if [[ -n "${E2E_UPGRADE_FROM:-}" && -z "${E2E_RELEASED_DIR:-}" ]]; then
  export E2E_RELEASED_DIR="$WORKDIR/released"
  image="$(make -s print-IMAGE)"
  for version in $E2E_UPGRADE_FROM; do
    # Out of the published image, because that is the program people run.
    echo "==> Downloading the released manager $version"
    mkdir -p "$E2E_RELEASED_DIR/$version"
    container="$(docker create "$image:$version")"
    docker cp "$container:/manager" "$E2E_RELEASED_DIR/$version/manager"
    docker rm "$container" >/dev/null
  done
fi

if [[ "${E2E_SKIP_HOSTS:-0}" != "1" ]]; then
  while read -r line; do
    host="${line#* }"
    if ! grep -qE "^127\.0\.0\.1[[:space:]]+$host\b" /etc/hosts 2>/dev/null; then
      echo "==> Mapping $host to loopback until this run ends (needs write access to /etc/hosts)"
      echo "$line" >> /etc/hosts
    fi
  done <<<"$HOSTS_LINES"
fi

echo "==> Clearing anything left by a previous run"
# The vault URL is generated per run, so a resource left behind would point the
# operator at a dead endpoint.
clear_cluster

CERT_MANAGER_VERSION="${CERT_MANAGER_VERSION:-$(make -s print-CERT_MANAGER_VERSION)}"

if [[ "${E2E_CERT_MANAGER:-0}" == "1" ]]; then
  echo "==> Installing cert-manager ${CERT_MANAGER_VERSION}"
  $KUBECTL apply -f "https://github.com/cert-manager/cert-manager/releases/download/${CERT_MANAGER_VERSION}/cert-manager.yaml" >/dev/null

  echo "==> Waiting for cert-manager to become available"
  $KUBECTL wait --for=condition=Available --timeout=300s \
    -n cert-manager deployment/cert-manager deployment/cert-manager-webhook deployment/cert-manager-cainjector

  # The webhook validates every cert-manager resource, and it accepts traffic a
  # little after the Deployment reports Available. Retry rather than racing it.
  echo "==> Creating the CA issuer chain"
  for attempt in $(seq 1 30); do
    if $KUBECTL apply -f test/e2e/testdata/issuer.yaml >/dev/null 2>&1; then break; fi
    if [[ "$attempt" == "30" ]]; then
      echo "the cert-manager webhook never accepted the issuer manifests"
      $KUBECTL apply -f test/e2e/testdata/issuer.yaml
      exit 1
    fi
    sleep 5
  done

  echo "==> Waiting for the root and intermediate certificates to be issued"
  $KUBECTL wait --for=condition=Ready --timeout=180s -n cert-manager certificate/e2e-root
  $KUBECTL wait --for=condition=Ready --timeout=180s -n cert-manager certificate/e2e-ca
fi

GATEWAY_API_VERSION="${GATEWAY_API_VERSION:-$(make -s print-GATEWAY_API_VERSION)}"

# Gateway API has to be installed before the operator starts: controller-runtime
# cannot open an informer for a type the API server does not serve, so the
# Gateway and HTTPRoute watches are decided once at startup.
echo "==> Installing Gateway API ${GATEWAY_API_VERSION} (standard channel)"
# On the server's side, because the largest CRD hardly fits into the annotation
# that kubectl would write otherwise. By force, because whoever installed it before
# may have done it the other way.
$KUBECTL apply --server-side --force-conflicts -f \
  "https://github.com/kubernetes-sigs/gateway-api/releases/download/${GATEWAY_API_VERSION}/standard-install.yaml" >/dev/null
$KUBECTL wait --for=condition=Established --timeout=120s \
  crd/gateways.gateway.networking.k8s.io crd/httproutes.gateway.networking.k8s.io >/dev/null

echo "==> Installing CRDs"
$KUBECTL apply -f config/crd/bases/ >/dev/null
if [[ "${E2E_CERT_MANAGER:-0}" != "1" ]]; then
  # The operator creates cert-manager Certificates. Nothing issues them here, so
  # their CRD is enough.
  go mod download github.com/cert-manager/cert-manager
  $KUBECTL apply -f \
    "$(go list -m -f '{{.Dir}}' github.com/cert-manager/cert-manager)/deploy/crds/cert-manager.io_certificates.yaml" >/dev/null
fi

echo "==> Creating the operator's ServiceAccount and RBAC"
$KUBECTL create namespace "$NAMESPACE" --dry-run=client -o yaml | $KUBECTL apply -f - >/dev/null
$KUBECTL create serviceaccount "$SA" -n "$NAMESPACE" --dry-run=client -o yaml | $KUBECTL apply -f - >/dev/null

# Exactly the ClusterRole that ships with the operator, no more.
$KUBECTL apply -f config/rbac/role.yaml >/dev/null
$KUBECTL create clusterrolebinding "${SA}-e2e" \
  --clusterrole=manager-role \
  --serviceaccount="${NAMESPACE}:${SA}" \
  --dry-run=client -o yaml | $KUBECTL apply -f - >/dev/null
# Leader election is disabled for the test, but the lease permission is part of
# the shipped configuration, so grant it the same way the chart does.
$KUBECTL create role "${SA}-leader-election" -n "$NAMESPACE" \
  --verb=get,list,watch,create,update,patch,delete --resource=leases.coordination.k8s.io \
  --dry-run=client -o yaml | $KUBECTL apply -f - >/dev/null
$KUBECTL create rolebinding "${SA}-leader-election" -n "$NAMESPACE" \
  --role="${SA}-leader-election" --serviceaccount="${NAMESPACE}:${SA}" \
  --dry-run=client -o yaml | $KUBECTL apply -f - >/dev/null

echo "==> Minting a ServiceAccount token for the operator"
TOKEN="$($KUBECTL create token "$SA" -n "$NAMESPACE" --duration=2h)"
SERVER="$($KUBECTL config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
$KUBECTL config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' \
  | base64 -d > "$WORKDIR/ca.crt" 2>/dev/null || true

OPERATOR_KUBECONFIG="$WORKDIR/operator.kubeconfig"
if [[ -s "$WORKDIR/ca.crt" ]]; then
  $KUBECTL config set-cluster e2e --server="$SERVER" --certificate-authority="$WORKDIR/ca.crt" \
    --embed-certs=true --kubeconfig="$OPERATOR_KUBECONFIG" >/dev/null
else
  $KUBECTL config set-cluster e2e --server="$SERVER" --insecure-skip-tls-verify=true \
    --kubeconfig="$OPERATOR_KUBECONFIG" >/dev/null
fi
$KUBECTL config set-credentials operator --token="$TOKEN" --kubeconfig="$OPERATOR_KUBECONFIG" >/dev/null
$KUBECTL config set-context e2e --cluster=e2e --user=operator --kubeconfig="$OPERATOR_KUBECONFIG" >/dev/null
$KUBECTL config use-context e2e --kubeconfig="$OPERATOR_KUBECONFIG" >/dev/null

echo "==> Building the manager"
go build -o "$WORKDIR/manager" ./cmd/manager

echo "==> Running the end-to-end suite"
E2E_KUBECONFIG="$KUBECONFIG" \
E2E_OPERATOR_KUBECONFIG="$OPERATOR_KUBECONFIG" \
E2E_OPERATOR_BIN="$WORKDIR/manager" \
E2E_CERT_MANAGER="${E2E_CERT_MANAGER:-0}" \
  go test -tags e2e -count=1 -v -timeout 20m ./test/e2e/
