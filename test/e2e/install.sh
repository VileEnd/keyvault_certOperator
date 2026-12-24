#!/usr/bin/env bash
#
# Installs what "make package" put into dist/ the way its users do. An upgrade
# has to be a new version number and nothing else, so the upgrade cases install a
# published release first and compare everything that has to stay as it was.
#
# Every case starts a k3s cluster of its own in a container and never reads a
# kubeconfig, so it cannot touch a cluster that somebody uses.
#
# Usage: test/e2e/install.sh new                  the chart, for the first time
#        test/e2e/install.sh chart v0.1.3         the chart, over that release
#        test/e2e/install.sh installer v0.1.3     install.yaml, over that release
#
# "make test-install" builds what this needs and runs all cases.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

CASE="$1"
RELEASE="${2:-}"
IMAGE="$(make -s print-IMAGE)"
VERSION="$(make -s print-VERSION)"
CHART="dist/keyvault-certoperator-$VERSION.tgz"
NAMESPACE=keyvault-certoperator-system
RESOURCES=test/e2e/testdata/upgrade.yaml
# The released image under another name, like a registry mirror has it. A mirror
# can lag behind, so the new manifests have to work with the old program.
MIRROR=mirror.invalid/keyvault-certoperator

WORKDIR="$(mktemp -d)"
export KUBECONFIG="$WORKDIR/kubeconfig"
cluster=""
on_exit() {
  local status=$? pod
  if [[ "$status" != 0 && -s "$KUBECONFIG" ]]; then
    step "failed, this is the state of the cluster"
    kubectl get pods,events -A || true
    kubectl describe pods -n "$NAMESPACE" || true
    for pod in $(kubectl get pods -n "$NAMESPACE" -o name); do
      kubectl logs -n "$NAMESPACE" "$pod" --tail=100 || true
    done
  fi
  if [[ -n "$cluster" ]]; then docker rm --force --volumes "$cluster" >/dev/null; fi
  rm -rf "$WORKDIR"
}
trap on_exit EXIT

step() { printf '\n==> %s: %s\n' "$CASE $RELEASE" "$*"; }

start_cluster() {
  local k3s port
  k3s="$(make -s print-K3S_VERSION)"
  cluster="$(docker run --detach --privileged --tmpfs /run --tmpfs /var/run \
    --publish 127.0.0.1::6443 "rancher/k3s:${k3s/+/-}" \
    server --disable traefik,servicelb,metrics-server,local-storage)"
  port="$(docker port "$cluster" 6443/tcp)"
  for _ in $(seq 1 90); do
    if docker exec "$cluster" cat /etc/rancher/k3s/k3s.yaml 2>/dev/null |
      sed "s|https://127.0.0.1:6443|https://$port|" > "$KUBECONFIG" &&
      kubectl wait nodes --all --for=condition=Ready --timeout=1s >/dev/null 2>&1; then
      return
    fi
    sleep 1
  done
  docker logs --tail 50 "$cluster"
  return 1
}

load_images() {
  docker save "$@" | docker exec --interactive "$cluster" ctr --namespace k8s.io images import - >/dev/null
}

# Before the operator, because it only watches the kinds that exist when it
# starts. Without them, a missing permission for one of them would not show.
install_crds() {
  local gateway_api
  gateway_api="$(make -s print-GATEWAY_API_VERSION)"
  kubectl apply --server-side -f \
    "https://github.com/kubernetes-sigs/gateway-api/releases/download/$gateway_api/standard-install.yaml"
  kubectl apply --server-side -f \
    "$(go list -m -f '{{.Dir}}' github.com/cert-manager/cert-manager)/deploy/crds/cert-manager.io_certificates.yaml"
  kubectl wait crd --all --for=condition=Established --timeout=60s >/dev/null
}

# Waits until exactly this image runs, without a restart, and has worked on the
# policy. Without the last part, "nothing changed" could mean that nobody looked.
# It must have been allowed to do everything that it tried.
#
# No Azure can be reached here, and the pod has to become ready all the same. If a
# probe depended on Key Vault, an Azure outage would restart the operator.
expect_running() {
  local pods since last=""
  kubectl rollout status -n "$NAMESPACE" deployment --timeout=3m
  pods="$(kubectl get pods -n "$NAMESPACE" -o json | jq '[.items[] | select(.metadata.deletionTimestamp | not)]')"
  diff -u --label expected --label running <(printf '%s, 0 restarts\n' "$1") \
    <(jq -r '.[] | "\(.spec.containers[0].image), \(.status.containerStatuses[0].restartCount) restarts"' <<<"$pods")

  since="$(jq -r '.[0].status.containerStatuses[0].state.running.startedAt' <<<"$pods")"
  for _ in $(seq 1 60); do
    last="$(kubectl get wildcardcertificatepolicy e2e-upgrade -o jsonpath='{.status.lastDiscoveryTime}')"
    if [[ ! "$last" < "$since" ]]; then
      kubectl wait wildcardcertificatepolicy/e2e-upgrade --for=condition=Ready --timeout=30s
      kubectl logs -n "$NAMESPACE" "$(jq -r '.[0].metadata.name' <<<"$pods")" > "$WORKDIR/log"
      # No version has been allowed to record which pod leads, and it is not needed.
      if grep forbidden "$WORKDIR/log" |
        grep --invert-match --fixed-strings 'cannot create resource \"events\" in API group \"\"'; then
        echo "The operator needs a permission that it does not have."
        return 1
      fi
      return
    fi
    sleep 1
  done
  echo "The program has run since $since and has not looked at the policy (last pass: ${last:-never})."
  return 1
}

# Prints what must not change in our resources. Another spec makes cert-manager
# issue a new certificate, and another UID means that something was deleted.
resources() {
  # Versions before 0.4.0 do not write down what a certificate is for, and those before
  # 0.5.1 not in the template for its Secret. cert-manager issues nothing for a new template.
  local new="" template=false
  if [[ "$RELEASE" == v0.[1-3].* ]]; then new=certsync.vileend.io/covers; fi
  if [[ "$RELEASE" == v0.[1-4].* || "$RELEASE" == v0.5.0 ]]; then template=true; fi
  kubectl get wildcardcertificatepolicies,keyvaultcertificatesyncs,certificates.cert-manager.io -A -o json |
    jq --arg new "$new" --argjson template "$template" '[.items[]
      | if $template and .kind == "Certificate" then del(.spec.secretTemplate.annotations, .metadata.generation) else . end
      | {kind, spec} + (.metadata | {namespace, name, uid, generation, labels, annotations, ownerReferences})
      | .annotations |= ((. // {}) | del(.[$new]))]'
}

# Lists the objects a manifest names, with their UIDs. Fails if one is missing.
objects() {
  kubectl get -f "$1" -o json |
    jq -r '.items[] | "\(.kind) \(.metadata.namespace // "-")/\(.metadata.name) \(.metadata.uid)"' | sort
}

remember() {
  resources > "$WORKDIR/resources"
  objects "$WORKDIR/manifest.yaml" > "$WORKDIR/objects"
}

# Helm and Flux delete what a new version no longer names. So the new manifest
# has to name everything that the released one did.
expect_unchanged() {
  local lost
  diff -u --label before --label after "$WORKDIR/resources" <(resources)
  lost="$(comm -23 "$WORKDIR/objects" <(objects "$WORKDIR/manifest.yaml"))"
  if [[ -n "$lost" ]]; then
    printf 'The new version deletes or replaces:\n%s\n' "$lost"
    return 1
  fi
}

# install_chart <helm> <chart> [flags]
install_chart() {
  "$1" upgrade --install operator "$2" --namespace "$NAMESPACE" --create-namespace \
    --values test/e2e/testdata/values.yaml --wait --timeout 3m "${@:3}"
  "$1" get manifest operator --namespace "$NAMESPACE" > "$WORKDIR/manifest.yaml"
}

# Applies the way Flux does: server-side, and it takes over fields of others.
install_overlay() {
  bin/kustomize build "$WORKDIR/overlay" > "$WORKDIR/manifest.yaml"
  kubectl apply --server-side --force-conflicts --field-manager=kustomize-controller \
    -f "$WORKDIR/manifest.yaml"
}

step "starting a cluster"
# The chart names the version, install.yaml the tag. Both are published.
docker tag "$IMAGE:v$VERSION" "$IMAGE:$VERSION"
images=("$IMAGE:v$VERSION" "$IMAGE:$VERSION")
if [[ -n "$RELEASE" ]]; then
  docker image inspect "$IMAGE:$RELEASE" >/dev/null 2>&1 || docker pull --quiet "$IMAGE:$RELEASE"
  # The node has to have all of its names. Once it has pulled an image itself, it pulls
  # the same one again for another name, and there is nothing behind the mirror's.
  docker tag "$IMAGE:$RELEASE" "$IMAGE:${RELEASE#v}"
  docker tag "$IMAGE:$RELEASE" "$MIRROR:$RELEASE"
  images+=("$IMAGE:$RELEASE" "$IMAGE:${RELEASE#v}" "$MIRROR:$RELEASE")
fi
start_cluster
load_images "${images[@]}"
install_crds

case "$CASE" in
  new)
    step "installing the chart"
    install_chart bin/helm "$CHART"
    kubectl apply -f "$RESOURCES"
    expect_running "$IMAGE:$VERSION"

    step "checking that the pod runs as locked down as the chart says"
    # Without the label, the Azure webhook skips the pod, which then fails at its
    # next restart and not when it is deployed.
    kubectl get pods -n "$NAMESPACE" -o json | jq --exit-status '.items[0]
      | .spec.securityContext.runAsNonRoot == true
      and .spec.containers[0].securityContext.readOnlyRootFilesystem == true
      and .spec.containers[0].securityContext.allowPrivilegeEscalation == false
      and .metadata.labels["azure.workload.identity/use"] == "true"'

    step "letting it read Secrets in one namespace only"
    install_chart bin/helm "$CHART" --set 'secretNamespaces={e2e-certs}'
    expect_running "$IMAGE:$VERSION"
    account="system:serviceaccount:$NAMESPACE:$(kubectl get deployment -n "$NAMESPACE" \
      -o jsonpath='{.items[0].spec.template.spec.serviceAccountName}')"
    diff -u --label expected --label allowed <(printf '%s\n' "e2e-certs yes" "e2e-apps no" "$NAMESPACE no") \
      <(for namespace in e2e-certs e2e-apps "$NAMESPACE"; do
        # The exit code says "no" as well.
        echo "$namespace $(kubectl auth can-i list secrets --as "$account" -n "$namespace" || true)"
      done)
    ;;

  chart)
    # Expanded below in a way that bash 3.2 accepts for an empty list.
    values=()
    # The chart of v0.1.3 names an image that did not exist. Everybody who runs it
    # has this value, and keeps it when the version changes.
    if [[ "$RELEASE" == v0.1.3 ]]; then values+=(--set "image.tag=$RELEASE"); fi

    step "installing the released chart with Helm 3"
    install_chart bin/helm3 "$(make -s print-CHARTS)/keyvault-certoperator" \
      --version "${RELEASE#v}" ${values[@]+"${values[@]}"}
    kubectl apply -f "$RESOURCES"
    expect_running "$(kubectl get deployment -n "$NAMESPACE" -o jsonpath='{.items[0].spec.template.spec.containers[0].image}')"
    remember

    step "upgrading to $VERSION with Helm 4 and the same values"
    install_chart bin/helm "$CHART" ${values[@]+"${values[@]}"}
    expect_running "$IMAGE:$VERSION"
    expect_unchanged

    step "running the released program from a mirror with the new chart"
    install_chart bin/helm "$CHART" --set "image.repository=$MIRROR" --set "image.tag=$RELEASE"
    expect_running "$MIRROR:$RELEASE"
    expect_unchanged

    step "removing the chart, which has to leave our resources alone"
    bin/helm uninstall operator --namespace "$NAMESPACE" --wait
    diff -u --label before --label after "$WORKDIR/resources" <(resources)
    ;;

  installer)
    mkdir "$WORKDIR/overlay"
    cp test/e2e/testdata/overlay.yaml "$WORKDIR/overlay/kustomization.yaml"

    step "installing the released install.yaml through an overlay"
    curl -sSfL -o "$WORKDIR/overlay/install.yaml" \
      "https://github.com/$(make -s print-REPOSITORY)/releases/download/$RELEASE/install.yaml"
    install_overlay
    kubectl apply -f "$RESOURCES"
    expect_running "$IMAGE:$RELEASE"
    remember

    step "upgrading to $VERSION in the same overlay"
    cp dist/install.yaml "$WORKDIR/overlay/install.yaml"
    install_overlay
    expect_running "$IMAGE:v$VERSION"
    expect_unchanged

    step "running the released program from a mirror with the new install.yaml"
    kustomize="$PWD/bin/kustomize"
    (cd "$WORKDIR/overlay" && "$kustomize" edit set image "$IMAGE=$MIRROR:$RELEASE")
    install_overlay
    expect_running "$MIRROR:$RELEASE"
    expect_unchanged
    ;;

  *)
    echo "Unknown case '$CASE'." >&2
    exit 1
    ;;
esac

step "passed"
