# Install, upgrade, go back

Set up [the Azure side](azure-setup.md) first. It gives you the client ID of the
operator's identity. Then install the operator with [Flux](#flux),
[Helm](#helm) or [kustomize](#kustomize). With Terraform, use
[the example there](azure-setup.md#terraform) instead.

Two things in the examples matter more than they look:

- **The allowed vaults.** The operator may write only to the vaults you list.
  [Always set the list](azure-setup.md#bounding-which-vault-the-operator-may-write-to).
- **The ServiceAccount's name.** Azure trusts only the name that you registered, so
  keep the names shown here. With another one every Key Vault call
  [fails](azure-setup.md#every-key-vault-call-fails-with-aadsts70021-or-aadsts700213),
  and the error does not say that a name is wrong.

## Flux

Commit these three objects. This is the form
[Flux recommends](https://fluxcd.io/flux/components/helm/helmreleases/#recommended-settings).
It needs Flux 2.7 or newer.

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: keyvault-certoperator-system
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata:
  name: keyvault-certoperator
  namespace: keyvault-certoperator-system
spec:
  interval: 1h
  url: oci://ghcr.io/vileend/charts/keyvault-certoperator
  layerSelector:
    mediaType: application/vnd.cncf.helm.chart.content.v1.tar+gzip
    operation: copy
  ref:
    tag: 0.5.0
---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: keyvault-certoperator
  namespace: keyvault-certoperator-system
spec:
  releaseName: keyvault-certoperator
  chartRef:
    kind: OCIRepository
    name: keyvault-certoperator
  interval: 30m
  driftDetection:
    mode: enabled # undo changes made by hand
  install:
    strategy:
      name: RetryOnFailure # try again instead of uninstalling
      retryInterval: 5m
  upgrade:
    strategy:
      name: RetryOnFailure
      retryInterval: 5m
  values:
    azure:
      clientId: <managed-identity-client-id>
      allowedVaults: ["my-vault"]
    serviceAccount:
      name: keyvault-certoperator
```

Do you already have a HelmRelease with `spec.chart`? Keep it; an upgrade changes
only its version. Keep its `releaseName` and namespace too: when one of them
changes, Flux uninstalls the running release before it installs the new one.

## Helm

Keep your settings in a file, `values.yaml`:

```yaml
azure:
  clientId: <managed-identity-client-id>
  allowedVaults: ["my-vault"]
serviceAccount:
  name: keyvault-certoperator
```

```bash
helm upgrade --install keyvault-certoperator \
  oci://ghcr.io/vileend/charts/keyvault-certoperator --version 0.5.0 \
  --namespace keyvault-certoperator-system --create-namespace \
  --values values.yaml --wait
```

Always name the version: without `--version`, Helm takes the newest.

## kustomize

The ServiceAccount has a different name here,
`keyvault-certoperator-controller-manager`, and Azure has to trust that one. Run
the [setup script](azure-setup.md#azure-cli) with
`SERVICE_ACCOUNT=keyvault-certoperator-controller-manager`, or set
`service_account_name` to that name in the Terraform module.

`install.yaml` comes with a placeholder for the client ID and without a list of
vaults. Set both in a `kustomization.yaml`:

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
- https://github.com/VileEnd/keyvault_certOperator/releases/download/v0.5.0/install.yaml
patches:
- patch: |
    apiVersion: v1
    kind: ServiceAccount
    metadata:
      name: keyvault-certoperator-controller-manager
      namespace: keyvault-certoperator-system
      annotations:
        azure.workload.identity/client-id: <managed-identity-client-id>
- target:
    kind: Deployment
    name: keyvault-certoperator-controller-manager
  patch: |
    - op: add
      path: /spec/template/spec/containers/0/args/-
      value: --allowed-vaults=my-vault
```

```bash
kubectl apply -k .
```

If Flux applies these files, save `install.yaml` next to them and name the file
under `resources` instead of its address. Flux would fetch the address again at
every reconciliation and
[advises against it](https://fluxcd.io/flux/faq/#should-i-be-using-kustomize-remote-bases).

## Read Secrets in fewer namespaces

The operator only asks for Secrets that are labelled for it, but its role allows it to
read every Secret in the cluster. Name the namespaces that your certificates are in,
and the role allows no others:

```yaml
secretNamespaces: ["cert-system"]
```

List the `certificateNamespace` of every policy, and the namespace of every
`KeyVaultCertificateSync` that you wrote yourself. This shows them all:

```bash
kubectl get wcp -o custom-columns=NAMESPACE:.spec.certificateNamespace
kubectl get kvcs -A
```

- **They have to exist** before you install or upgrade the chart. If one does not, Helm
  names it and changes nothing. To find out, it has to be allowed to read namespaces.
- **Take a namespace out of the list before you delete it.** Otherwise the operator does
  not start any more after its next restart, and nothing at all is synced.
- **What you leave out is not synced any more.** Its status says `ConfigInvalid`, and
  what is in Key Vault stays as it is.
- With kustomize, add `--secret-namespaces=cert-system` the way `--allowed-vaults` is
  added above. Then take `secrets` out of the ClusterRole
  `keyvault-certoperator-manager-role`, and allow `get`, `list` and `watch` on them
  with a Role in each of the namespaces.

## Upgrade

Change the version, and nothing else:

| Installed with | The version is in |
|---|---|
| Flux, `OCIRepository` | `spec.ref.tag` |
| Flux, `HelmRelease` with `spec.chart` | `spec.chart.spec.version` |
| Flux, chart from this Git repository | `spec.ref.tag` of the `GitRepository`, with a `v` in front |
| Helm | `--version` in the command above |
| kustomize | the address of `install.yaml`, or your copy of the file |
| Terraform | `version` of the `helm_release` and `?ref=` of the module |

The operator restarts once. Your certificates, their names and your listeners stay
as they are, and nothing is issued or imported again. What changed is in the
[release notes](https://github.com/VileEnd/keyvault_certOperator/releases).

**Did you apply `install.yaml` directly,** and set the client ID afterwards or in
your copy of the file? Then the new file puts the placeholder back and drops your
list of vaults, and no renewed certificate reaches Key Vault. Put both settings into
a `kustomization.yaml` first, as [shown above](#kustomize), and upgrade with
`kubectl apply -k .`.

**Leave `image.tag` empty.** Each chart runs the program it was released with.
Charts before 0.1.4 needed `image.tag` to start at all, so yours may still set
`v0.1.1`, `v0.1.2`, `v0.1.3` or `latest`. Newer charts ignore these four, and you
do not have to remove them. If you set another tag, or use your own copy of the
image through `image.repository`, change the tag together with the version. The same
goes for an image that you set outside the values, with `postRenderers`,
`spec.images` or `images:` in a `kustomization.yaml`: the old program would keep
running, and Flux would still report the new version.

**Name one version, not a range and not a branch.** With a range, such as
`semver: ">=0.1.4"`, Flux deploys every new release by itself. The branch `main`
names a version before its image is published.

## Go back

Set the old version again, in the same place. Do not use `image.tag` for it: the
chart ignores the four tags above, and any other tag runs that program with the
permissions and CRDs of the new chart.

The [changelog](../CHANGELOG.md) says so if there is something to do before that.
So far there is for every version, so go back one at a time.

## Check afterwards

1. The right version runs. `IMAGES` ends in it, and all pods are `READY`:

   ```console
   $ kubectl get deployment -n keyvault-certoperator-system -o wide
   ```

   With Flux, `kubectl get helmrelease -A` also says `True` and names the version.

2. Every policy and every sync resource is `READY`, and every policy says `True` under
   `CERTS READY`:

   ```console
   $ kubectl get wcp,kvcs -A
   ```

   A new installation has none yet; [declare a policy](../README.md#3-declare-a-policy).

3. Nothing was imported again. Unless the certificate was renewed in the meantime,
   its newest version is older than your upgrade:

   ```console
   $ az keyvault certificate show --vault-name my-vault -n wildcard-x-com \
       --query attributes.created -o tsv
   ```

## Move the certificates to another namespace

The `certificateNamespace` of a policy cannot be changed. Everything in the old
namespace would stay behind, and the certificates in Key Vault would go on belonging
to it. A second policy can take over instead, and your listeners have a certificate
at every step. If you have set `watchNamespaces` or `secretNamespaces`, add the new
namespace there first.

1. Look at the list of the old policy. Every listener has to use the certificate that
   is named there for its hostname. If one uses another, change it now, because only
   these certificates move:

   ```console
   $ kubectl get wcp <old policy> -o jsonpath='{.status.applicationGateway.listeners}' | jq
   ```

2. Create a policy with another name and the new `certificateNamespace`. The rest
   stays the same. Wait until its certificates are issued:

   ```console
   $ kubectl get certificate -n <new namespace>
   ```

3. Look at the same list of the new policy. If it names another certificate for a
   hostname, point the listener at that one as soon as the sync resource with its name
   is `READY`:

   ```console
   $ kubectl get kvcs -n <new namespace>
   ```

   **If the hostname of a listener is missing in the new list, stop here.** The new
   policy has no certificate for it, because nothing routes it at the moment or because
   `maxCertificates` is reached.

4. Those that are not `READY` have a name that is still in use, and Key Vault still
   gets the old certificates. Hand these names over. If a listener from step 3 is waiting
   for one of them, begin with that one, and point the listener at it before you hand over
   the name that it uses now. Each of the sync resources says how, under `Message`, and
   `Reason` is `VaultCertificateNotOwned`:

   ```console
   $ kubectl describe kvcs -n <new namespace>
   ```

   Within about an hour the new certificate is in Key Vault under the old name, and the
   listener follows by itself. The old policy then says that its certificates are not
   ready, because they no longer reach Key Vault.

5. When the new policy says `True` under `CERTS READY`, delete the old one. Its
   Certificates and sync resources go with it. Its Secrets and everything in Key Vault
   stay. If you delete the old namespace as well, take it out of `secretNamespaces`
   first.

**With `force: true` in your Flux Kustomization, do not even try to edit the field.**
Flux answers a refused change by deleting the policy and creating it again. The old
Certificates and sync resources go with it, and the listeners keep a certificate that
nothing renews until you have handed over every one of them as in step 4.

## Switch between the chart and kustomize

Both ways share the namespace and the two CRDs, and nothing else that the operator
needs. **Do not lose the CRDs:** deleting them deletes every policy and every sync
resource in the cluster. A switch does not touch the certificates in Key Vault or your
listeners.

Before you start, let Azure trust the other ServiceAccount name as well:

```console
$ az identity federated-credential create \
    --identity-name keyvault-certoperator -g my-rg --name <any-new-name> \
    --issuer "$(az aks show -g my-rg -n my-aks --query oidcIssuerProfile.issuerUrl -o tsv)" \
    --subject system:serviceaccount:keyvault-certoperator-system:<the-other-ServiceAccount>
```

Once the new installation runs, delete the credential of the old name. If
Terraform manages the credential, do neither: change `service_account_name` in the
module, right before you switch.

### From kustomize to the chart

First upgrade the kustomize installation to the version of the chart that you
want. It has to be 0.1.4 or newer: from then on the CRDs carry
`kustomize.toolkit.fluxcd.io/prune: disabled`, and Flux leaves them alone. Wait
until it is applied. Then:

- **With Flux:** in one commit, replace `install.yaml` and its patches with
  [the three objects above](#flux), in the same Flux `Kustomization`. The
  `Namespace` has to be among them, or Flux deletes it with everything in it.
- **By hand:** remove the old operator, piece by piece. Never use
  `kubectl delete -k` or `-f install.yaml` for this, because they delete the CRDs
  and the namespace too.

  ```bash
  kubectl delete -n keyvault-certoperator-system \
    deployment,serviceaccount keyvault-certoperator-controller-manager
  kubectl delete -n keyvault-certoperator-system \
    role/keyvault-certoperator-leader-election-role \
    rolebinding/keyvault-certoperator-leader-election-rolebinding
  kubectl delete \
    clusterrolebinding/keyvault-certoperator-manager-rolebinding \
    clusterrolebinding/keyvault-certoperator-metrics-auth-rolebinding \
    clusterrole/keyvault-certoperator-manager-role \
    clusterrole/keyvault-certoperator-metrics-auth-role \
    clusterrole/keyvault-certoperator-metrics-reader
  ```

  Then [hand the CRDs to Helm](#helm-refuses-the-crds) and install the chart.

### From the chart to kustomize

The chart leaves its CRDs behind when it goes, unless you turned `crds.keep` off.

- **With Flux:** in one commit, replace the three objects with `install.yaml` and
  its patches, in the same Flux `Kustomization`. `install.yaml` brings the
  namespace itself.
- **By hand:** run
  `helm uninstall keyvault-certoperator -n keyvault-certoperator-system`, then
  `kubectl apply -k .`.

### Helm refuses the CRDs

Helm does not take over objects that it did not create:

```
invalid ownership metadata; label validation error: missing key
"app.kubernetes.io/managed-by": must be set to "Helm"
```

You see this after kustomize, and with a chart installed from a clone older than
v0.1.1. Those kept the CRDs in the chart's `crds/` directory, which Helm installs
once and never updates. Hand the CRDs over once, then run the Helm command again:

```bash
for crd in keyvaultcertificatesyncs wildcardcertificatepolicies; do
  kubectl label crd $crd.certsync.vileend.io \
    app.kubernetes.io/managed-by=Helm --overwrite
  kubectl annotate crd $crd.certsync.vileend.io \
    meta.helm.sh/release-name=keyvault-certoperator \
    meta.helm.sh/release-namespace=keyvault-certoperator-system --overwrite
done
```

With Helm 4, add `--server-side=false` to that one run; later runs remember it.
Otherwise kubectl stays an owner of the CRDs, and the next version that changes one
of them stops with a conflict. If that already happened, the flag repairs it.

Flux takes the CRDs over by itself.
