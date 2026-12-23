# Changelog

What each version changes for you. The pull requests behind it are listed in the
[releases](https://github.com/VileEnd/keyvault_certOperator/releases).

Unless a section says otherwise, an upgrade is a new version number and nothing
else. [How to upgrade and how to go back](docs/install.md#upgrade).

## 0.3.0

It tells you when something is wrong, and where to look.

**Fixed**

- **An error that comes back every hour raises an alert within two hours.** The operator
  tries some errors again only once an hour, for example a Secret without a usable
  certificate. `CertSyncFailing` cannot see those. The new `CertSyncNotReady` can.
- **The alerts name the right resource.** They printed the namespace of the operator
  instead of the one the resource is in.
- **`CertSyncOperatorDown` stays silent while the operator runs.** If Prometheus scraped
  it under another job name than the chart's, this critical alert never went away. It
  looks at `controller_runtime_max_concurrent_reconciles`, so let that metric through if
  your scraper filters.
- **A new pod no longer turns an alert about expiry or a stale sync into two,** and does
  not make it wait from the beginning again. These alerts lose the labels `pod` and
  `instance`.
- `CertSyncFailing` ends when you delete the resource. It went on for several minutes.

**New**

- **Four more alerts** with `metrics.prometheusRule.enabled=true`: `CertSyncNotReady`,
  `CertSyncPolicyNotReady`, `CertSyncPolicyCertificateNotIssued` and
  `CertSyncHostsNotCovered`. If something is broken already, they fire soon after the
  upgrade. Every alert says what to look at first, with the command for it.
  [All alerts](README.md#monitoring).
- With `metrics.enabled=true`, the chart brings a ClusterRole that allows reading the
  metrics. If your scraper gets a 403, [bind it](README.md#monitoring). If you made one
  with the same name yourself, `keyvault-certoperator-metrics-reader`, Helm stops before
  it changes anything. Delete yours and upgrade again: a binding to it stays, and works
  with the new one. Flux takes yours over by itself.
- Three chart values: `metrics.serviceMonitor.apiVersion` for the Prometheus that Azure
  Monitor runs in AKS, `metrics.serviceMonitor.authorization` for one that must not read
  its token from a file, and `logging.level`.

## 0.2.0

One bad entry no longer harms the others.

**Fixed**

- **A hostname that disappears for a moment no longer breaks its listener.** Its name
  was taken off the certificate at once, so the certificate was issued again, and the
  listener that served the name got one without it. A name now stays until the next
  renewal, and longer if something still routes it. The new status field `keptNames`
  shows such names.
- **A hostname that the CA refuses no longer blocks its zone.** The zone's
  certificate could not be renewed any more, and the policy still said Ready. Names
  that every public CA refuses are now skipped and listed in `status.skippedHosts`.
- **One typo no longer stops everything.** A `resyncInterval` such as `1d` in a
  single resource stopped the operator for all of them. It now counts as `1h` and
  causes a Warning event. Anything below one minute counts as one minute.
- **The listener list in `status` stays while discovery cannot be trusted.** It was
  overwritten, so a tool that applies it could remove listeners in use. The
  `Discovered` condition now says what is wrong.
- **One certificate that fails no longer holds up the others.** That goes for
  creating them and for pruning.
- **Pruning waits for the replacement.** With `orphanPolicy: Prune`, a certificate
  goes only once Key Vault holds the ones that are now planned for its hostnames.
- **Resources that a policy did not create are left alone.** If one already had the
  name of a planned certificate, the policy replaced its contents. The policy now
  says Ready=False and names the command that hands the resource over.
- **A sync without `certificateName` keeps its name in Key Vault** when hostnames are
  added or removed. If the name does change, a Warning event says so.
- **A new pod is ready only when it can read everything it needs.** Before, one
  without a permission replaced the working pod, and the upgrade looked fine.
- Policies whose name has more than 63 characters work.

**Changed**

- **No more finalizers.** Policies and syncs can be deleted without a running
  operator. The new version takes the old finalizers off when it starts.
- If discovery fails, the reason in the policy's status is `DiscoveryFailed`. It was
  `VaultError`.

**New**

- The image is signed. This proves that our workflow built it, and from which commit:

  ```bash
  gh attestation verify oci://ghcr.io/vileend/keyvault-certoperator:v0.2.0 \
    --repo VileEnd/keyvault_certOperator
  ```

**Azure setup**

- **`setup.sh` gives the operator less.** Its role can only read and import
  certificates. Before, it could also delete and purge them. If you run the script
  again, an identity that has the broad role keeps it, and the script prints the
  command that removes it.
- **`setup.sh` changes nothing that exists.** Run for a second cluster in the same
  resource group, it took the operator's Azure access away in the first one. And it
  updated the cluster every time, also if both features were on already.
- **Terraform:** the new output `helm_values_yaml` goes straight into `helm_release`.
  The `set` blocks that `helm_values` feeds are gone since version 3.0 of the Helm
  provider. Two new settings, `grant_application_gateway_access` and
  `import_only_role_name`, are for configurations that also create the gateway's
  identity, and for using the module more than once.
- **The Terraform module needs `azurerm` 4.65.0 or newer.** It changes nothing that
  it already created.

**Before you go back to 0.1.x**

Correct every `resyncInterval` that a Warning event complains about. Version 0.1.x
stops when it reads one.

## 0.1.4

The same operator as 0.1.3 with current libraries. Nothing is issued or imported
again.

**Fixed**

- **The chart starts with its default values.** It asked for the image `0.1.3`, and
  only `v0.1.3` existed. Every version is now published under both names, and the
  missing ones for 0.1.1 to 0.1.3 were added. If you set `image.tag` to work around
  this, you can leave it: together with our own image, the chart ignores `v0.1.1`,
  `v0.1.2`, `v0.1.3` and `latest`, so that an upgrade really starts the new version.
- **A known vulnerability,** [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051), in
  a library that the import into Key Vault uses.
- **An upgrade from Git or with `install.yaml` starts the new version.** The
  manifests in Git named the image `latest`, so a new version changed nothing.
- **Deleting a Flux Kustomization keeps the CRDs.** With `prune: true` it deleted
  them, and every policy and every sync with them.
- **No message tells you to delete a certificate in Key Vault any more.** That takes
  down the listener that serves it. The messages now say how to enable the
  certificate again, recover it, or hand it over to another Secret.

**Changed**

- The operator talks to Key Vault with API version `2026-04-01`. Version 0.1.3 used
  `2025-07-01`.
- The image name `latest` stays on 0.1.3 for good, so that it never deploys anything
  by itself.

**New**

- A guide for [installing, upgrading and going back](docs/install.md), Flux first.
- How to [report a security problem](SECURITY.md).
