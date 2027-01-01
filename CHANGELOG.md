# Changelog

What each version changes for you. The pull requests behind it are listed in the
[releases](https://github.com/VileEnd/keyvault_certOperator/releases).

Unless a section says otherwise, an upgrade is a new version number and nothing
else. [How to upgrade and how to go back](docs/install.md#upgrade).

## 0.5.3

It sets limits for how often changing hostnames lead to new certificates.

**Changed**

- **Hostnames that change all the time no longer lead to one certificate after the other.** A
  certificate that is less than a day old and that is not planned any more now counts for
  `maxCertificates`. So if you try out many hostnames on one day, a new one may have to wait, and
  `status.skippedHosts` says so. What exists always keeps its place. For the same reason,
  `orphanPolicy: Prune` deletes a certificate only once it is a day old, unless you took its zone
  away.
- **The names of one certificate change at most ten times in 24 hours**, and once a minute.
  After that, new ones wait until the first of these changes is a day old or the certificate is
  renewed. If the certificate was never issued or its renewal is due, names still change, but
  only once an hour. A name that is in use comes back at once all the same.
  `status.skippedHosts` lists those that wait, and `certsync_hosts_uncovered` counts them with
  the new reason `changes_too_often`. The annotation `certsync.vileend.io/names-changed` now
  holds the last ten times instead of one.
- **All names of a zone's certificate together have at most 10,000 characters.** Key Vault
  refuses a certificate that is too large. Names that are in use stay, and 100 names of up to 100
  characters fit as before.

**Fixed**

- `status.vaultCertificateVersion` is right again after the next sync, if it could not be written
  after an import.
- A new hostname that the CA does not issue now also leaves a certificate that runs out if
  hostnames that are in use come back at the same time.
- The operator no longer remembers each vault that a sync resource has ever named.
- The guides say when `install.yaml` serves metrics, what the operator may do for that, and
  [when to set `azure.vaultOwnership: strict`](docs/azure-setup.md#bounding-which-certificates-the-operator-may-replace).

## 0.5.2

It needs less memory in clusters with large Ingresses, and it leaves a certificate alone while
the CA works on it.

**Changed**

- **The operator needs much less memory.** It remembers only what it reads: of an Ingress or a
  route the hostnames, and of a Secret the certificate and its key. With six Ingresses of
  110,000 hostnames each, it needs less than 121 MiB instead of 322. It also keeps to the memory
  limit of its container by itself, unless you set `GOMEMLIMIT`.
- **One object cannot take all the memory.** Of an Ingress, the first 10,000 hostnames in the
  alphabet count. If there are more, the condition `Discovered` says so, and until you split it
  up, nothing is pruned and no name leaves. A Secret with more than 256 KiB in `tls.crt` or
  `tls.key` is refused with the reason `SourceInvalid`. All public CAs together are smaller
  than that.
- **Several changes of routes lead to one pass.** The operator waits two seconds after a
  change. If a new app comes with several Ingresses, that is one order at the CA instead of
  one for each.

**Fixed**

- **A running order is not started again.** A changed list of names makes cert-manager begin
  from the start. In a zone where hostnames come and go often, a renewal could take very long.
  Now the names stay as they are while the CA works, except in the first five minutes. A new
  hostname waits until the certificate is issued, and not longer than an hour. Until then,
  `status.skippedHosts` lists it, and `certsync_hosts_uncovered` counts it with the new reason
  `ordering`. The alert `CertSyncHostsNotCovered` leaves this reason out. If you have copied
  the rules, do the same. When the operator changes the names of a `Certificate`, it writes the
  time into the annotation `certsync.vileend.io/names-changed`.

## 0.5.1

It fixes mistakes in zones with more than 100 hostnames or with one that the CA refuses, and
between policies with the same `certificateNamespace`.

**New**

- **A Secret name that cannot exist is refused at once**, for example `My-Secret` or
  `other-namespace/my-secret` in a `KeyVaultCertificateSync`. Before, the resource waited
  for ever. One that is in your cluster already stays there and says `SourceInvalid`. If it
  comes from Git, correct it there, because a new cluster refuses it.

**Fixed**

- **A full certificate keeps the names that are in use.** A certificate holds 100 names. In
  a zone with more, a new hostname could push out one that a listener still uses. Now the
  new one waits in `status.skippedHosts`, until the certificate renews and one of its names
  is no longer routed. If its route comes back before the CA has issued the new certificate,
  it gets the place back. If all stay in use, add a zone for the new hostname, such as
  `new.x.com`, and it gets a certificate of its own. 0.4.0 fixed only a part of this.
- **Policies no longer take each other's certificate names.** With zones like
  `foo.example.com` and `foo-example.com`, the second policy never got a certificate. With
  `orphanPolicy: Prune` it could also take over the name, and a listener got a certificate
  for other hostnames. Now it gets a name of its own, if both have the same
  `certificateNamespace` and no zone of one lies inside a zone of the other. So if one of
  your policies says that a certificate belongs to another policy, it gets one under a new
  name with the upgrade. Point your listeners at the name in its
  `status.applicationGateway.listeners`.
- **A new hostname no longer costs the others their certificate.** The hostnames of a zone
  share one, and a CA issues it with all of its names or not at all. If it refused a new
  one, the certificate could not be renewed any more and expired. Now it is renewed in time
  without the new names. `CertificatesReady` is False and shows what cert-manager says.
  [What still stops a renewal](README.md#design-decisions-worth-knowing).
- **A policy that is deleted and created again goes on with the certificates in its listener
  list.** It could take an older one instead, for example after a change of `grouping`, and
  nothing renewed the one that the listener uses. Now it does so only if a retained one for
  the same zone was renewed later.
- **A name stays on its certificate as long as a routed hostname needs it.** If `shop.x.com`
  got a zone of its own and nothing else needed `*.x.com`, that name left the old certificate
  at the next renewal, although the listener of `shop.x.com` still used it.
- **A wider zone no longer fails at Let's Encrypt.** If `x.com` took the place of the zone
  `shop.x.com`, the certificate asked for `shop.x.com` and `*.x.com`. Let's Encrypt refuses to
  put both on one. Now it gets only the wildcard, which is enough.
- **You can take back a change of the zones that the CA refused.** When you went back to the
  old zone, the policy made another certificate, and nothing renewed the one that the
  listener uses. Now that one goes on.
- **At `maxCertificates`, a certificate that is in use gets its place back from one that was
  never issued.** Before, that one could keep the place for good, if the last route of the
  other was gone for a moment.
- **A hostname with a very long domain no longer blocks its zone.** No public CA can check a
  domain with more than 237 characters, so the hostname is skipped now.
- **An upgrade from 0.2.0 or 0.3.0 no longer mixes up two certificates.** If one policy has
  zones like the two above, 0.4.0 and 0.5.0 could take the certificate of one for that of
  the other. They then asked for a third one and, with `orphanPolicy: Prune`, stopped
  renewing one that was in use.
- **A Secret with a made-up key no longer holds up the other certificates.** Somebody who may
  write a Secret for a `KeyVaultCertificateSync` could put an RSA key into it that the operator
  computes with for minutes to days. With a few of them, nothing else was synced meanwhile.
  Now a key with more than 4096 bits, which Key Vault does not take, is `SourceInvalid` at
  once, and a chain with many or huge CA certificates costs little.
- **A certificate that Key Vault refuses is `SourceInvalid`.** The message ends in Key
  Vault's own words. Before, the operator sent it again and again, in the end about every 17
  minutes.

**Changed**

- The first pass adds the annotation `certsync.vileend.io/covers` to the Secret of every
  certificate that a policy requires, by way of its `Certificate`. Nothing is issued or
  imported again. `CertificatesReady` is False until the policy looks at them again, which
  takes a minute or two.
- The role no longer allows `get`, nor `patch` for a status, because no version uses them.
  That does not hide any Secret, because `list` shows its content as well.
  [`secretNamespaces`](docs/install.md#read-secrets-in-fewer-namespaces) does.
- The Terraform example for AKS uses version 3 of the Helm provider. If you apply the
  example itself and not a copy, run `terraform init -upgrade` once. That also takes the
  newest azurerm provider. The module is the same.
- `make deploy` and `make install` stop if kubectl points at a cluster that is not on your
  machine. To go on, name it: `make deploy CLUSTER=my-context`.
- There are now [rules for contributions](CONTRIBUTING.md).

**Before you go back to 0.5.0 or older**, look at `status.skippedHosts`. If a name waits
there because the certificate already carries 100 names, the older version puts it on at
once. It takes off another one for it, and a listener may use that. So first remove the
routes of the hostnames that wait. If a `*.x.com` waits because of `issueZoneWildcards`,
switch that off.

Look at `CertificatesReady` as well. If it is False because the CA refuses a new hostname,
remove the route of that too. As long as it is there, the older version cannot renew the
certificate of the zone.

## 0.5.0

The operator gets by with fewer permissions.

**New**

- **`secretNamespaces` limits which Secrets the operator may read.** So far its role
  allows every Secret in the cluster. Name the namespaces that your certificates are in,
  and it allows no others. Without the setting nothing changes.
  [How to find the right ones](docs/install.md#read-secrets-in-fewer-namespaces).

**Changed**

- The role no longer allows what the operator never does: create or delete a policy,
  patch a `Certificate`, or touch any lease but its own.
- Another `azure.clientId`, `azure.tenantId` or annotation of the ServiceAccount now
  restarts the operator. Before, it went on with the old identity until something else
  restarted it.

**Before you go back to 0.4.0 or older** with kustomize, take `--secret-namespaces` out
again if you have added it, and undo your changes to the roles. The older program does
not know the flag and does not start. An older chart ignores `secretNamespaces` and
allows every Secret again.

## 0.4.0

A certificate keeps its name in Key Vault.

**Fixed**

- **New hostnames no longer rename a certificate.** If nothing needs `*.x.com` itself,
  the certificate of the zone is named after its first name in the alphabet. When a
  hostname appeared that sorts before it, the operator made a second certificate under
  another name. The listener stayed on the first one, which got no new hostnames, and
  with `orphanPolicy: Prune` it was not even renewed any more. Now the name stays.
- **A name never goes to another certificate.** `foo.example.com` and `foo-example.com`
  both lead to `wildcard-foo-example-com`. When the second one appeared, or the first
  one was gone for a moment, they could swap, and a listener got a certificate for
  other hostnames.
- **Both also hold with `orphanPolicy: Prune`.** A pruned certificate gets its name back
  when one of its hostnames is back. Until then no other certificate of this policy gets
  it. This works as long as its Secret is there.
- **A certificate that somebody deletes comes back with all of its names.** The new one
  lacked those that no route needs there any more, but that a listener may still use. The
  same happened when only the sync resource was deleted.
- **Another `grouping` or a wider zone continues the certificates you have**, as far as
  they still cover something that is needed.
- When there are more certificates than `maxCertificates` allows, those that are in use
  come before old ones that are needed again. The same goes for the names in a zone that
  has more than 100 of them.

**Changed**

- **`certificateNamespace` can no longer be edited.** The old certificates stayed behind
  and went on feeding Key Vault, while the policy said Ready.
  [How to move them](docs/install.md#move-the-certificates-to-another-namespace).
- The first pass adds the annotation `certsync.vileend.io/covers` to every Certificate
  and sync resource that a policy still needs. Nothing else changes, and nothing is
  issued or imported again.

**Before you go back to 0.3.0 or older**, set `orphanPolicy: Retain` in every policy that
has `Prune`. Older versions name the certificates after their hostnames again. If
hostnames have changed in the meantime, such a version makes a second certificate, and
with `Prune` it deletes the one that your listener uses. Keep `Retain` until you have
upgraded again. Before you set `Prune`, point your listeners at the certificates that
`status.applicationGateway` names.

## 0.3.0

It tells you when something is wrong, and where to look.

**Do you use the chart's alerts?** If something is broken already, the first ones fire
about six minutes after the upgrade, and the last ones within two hours.

**New**

- **A policy says whether its certificates are really there.** Its condition
  `CertificatesReady` is True when every certificate is issued and in Key Vault. If
  not, the message names the first one, what cert-manager says about it, and where to
  look. `Ready` still means that the policy did its part, because Flux waits for it.
- **Retained certificates are listed** with their issuer in
  `status.retainedCertificates`. They were only counted, so nobody noticed when the
  issuer of one was removed and it was about to expire.
- **`kubectl get` shows more:** the reason if something is not ready, and for a policy
  also whether its certificates are ready and how many hostnames it skipped.
- **Warnings about a certificate that is synced and still needs a look.** Each one is a
  Warning event, and the message of `Ready` names all of them.
  The [guide](docs/azure-setup.md#a-sync-works-and-still-warns)
  says what to do.
  - `ReplacedInVault`: somebody else replaced the certificate, most likely a second
    cluster. Only one active cluster may write a certificate name in a vault.
  - `OwnedByAnotherSource`: the certificate matches, but it belongs to another Secret, so
    the next renewal will be refused.
  - `IncompleteChain`: the issuer of the certificate is not in `tls.crt`.
  - `ReplacedDisabledVersion`: an import replaced a disabled version with an enabled one.
- **Four more alerts** with `metrics.prometheusRule.enabled=true`: `CertSyncNotReady`,
  `CertSyncPolicyNotReady`, `CertSyncPolicyCertificateNotIssued` and
  `CertSyncHostsNotCovered`. Every alert says what to look at first, with the command
  for it. [All alerts](README.md#monitoring).
- **Three new metrics** for them: since when something is not ready, since when a
  certificate is missing, and how many hostnames in your zones have none.
- Four chart values: `metrics.readerRole.create` for a ClusterRole that
  [a scraper with a 403](README.md#monitoring) needs, `metrics.serviceMonitor.apiVersion`
  for the Prometheus that Azure Monitor runs in AKS, `metrics.serviceMonitor.authorization`
  for one that must not read its token from a file, and `logging.level`.

**Fixed: security**

- **No log level shows a private key.** From `--zap-log-level=8` on, the operator could
  write whole Secrets into its log. The flag now stops at 7. The chart had no value for
  it, so this only concerns you if you patched it into the Deployment. If you did, renew
  the certificates with new keys.
- **Messages do not repeat what they should not.** The error about a wrong `vaultURL`
  showed the whole address, with a password if there was one in it. And a sync could
  bring any text into its message through `secretRef.name`. A name that no Secret can
  have is now `SourceInvalid`, without the name.

**Fixed: status**

- **Ready no longer stays True while Key Vault cannot be reached.** A pass that ran out
  of time could not write its result, and neither could one with a very long error, such
  as the page of a proxy.
- **"Not After" is a date.** `kubectl get` showed `<invalid>` for every valid
  certificate.
- **A Secret that cannot be used is reported as `SourceInvalid`.** One of the wrong
  type, without `tls.crt` or `tls.key`, or with a broken certificate was `VaultError`, and
  the operator tried it again and again. So was one with an Ed25519 key, which Key Vault
  does not take. A certificate without DNS names was `ConfigInvalid`.
- **Without a client ID the operator does not start.** With an empty one, or with the
  zeros that `install.yaml` comes with, it said that it is ready and failed at every
  sync. The message names what to check.
- A policy says so if its `certificateNamespace` is not one of the `watchNamespaces`.
- A sync of a certificate with more than 100 names reports its result.
- Somebody who changes a generated resource at the same moment no longer makes the
  policy say Ready=False.

**Fixed: alerts and metrics**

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
- **The expiry metrics survive a restart.** They came back only with the next good
  sync, so they were missing while Key Vault could not be reached.
- `CertSyncFailing` ends when you delete the resource. It went on for several minutes.

**Fixed: Key Vault**

- **A vault with a private endpoint works with every address of it.** A `vaultURL` with
  `vaultcore` or `privatelink.vaultcore` in it was accepted, and the operator could
  never log in there. It now means the same vault as the plain name, and so does an
  entry in `allowedVaults`. A private endpoint only changes DNS, so the name is enough.
  A `vaultURL` that ends in `:443` had the same problem, and works as well.
- **An import is sent again only when Key Vault is throttling.** After a server error or
  a lost connection it was sent up to three more times, although Key Vault may have
  stored it already. Each of them could add a version, and a version stays for good.
- **A renewal over a disabled version is Ready.** The new version is enabled, but the
  resource said for an hour that Application Gateway cannot serve it.
- **cert-manager's temporary certificate is not imported.** With the annotation
  `cert-manager.io/issue-temporary-certificate`, the Secret first holds a certificate
  that no client trusts. The operator now waits for the real one.
- **`VaultConflict` names all three causes.** A soft-deleted certificate is one. A key or
  a secret can have the name as well, or another operation on it is still running.

**Changed**

- A `vaultURL` that no vault can have is `ConfigInvalid` at once, and a policy with one
  orders no certificates. Before, the operator tried it again and again.
- The event about a mistake in a policy has the reason `ConfigInvalid`, like its
  condition. It was `DiscoveryFailed`.

**Before you go back to 0.2.0 or older**, replace a `vaultURL` with `vaultcore`,
`privatelink.vaultcore` or `:443` in it by `keyVault.name`. Older versions cannot log in
there, so nothing would renew the certificates in Key Vault. A policy does not change the
sync resources of its retained certificates, so do it there too, and write the plain name
of the vault into `azure.allowedVaults`. If you have set `metrics.serviceMonitor.apiVersion`,
switch `metrics.serviceMonitor.enabled` off, or Helm refuses the older chart.

## 0.2.0

One bad entry no longer harms the others.

**Fixed**

- **A hostname that disappears for a moment no longer breaks its listener.** Its name
  was taken off the certificate at once, so the certificate was issued again, and the
  listener that served the name got one without it. A name now stays until the next
  renewal or a failed issuance, and longer if something still routes it. The new status
  field `keptNames` shows such names. They never cost you the certificate: if it cannot
  be renewed, they leave it in time.
- **A hostname that every public CA refuses no longer blocks its zone.** The zone's
  certificate could not be renewed any more, and the policy still said Ready. Such
  names are now skipped and listed in `status.skippedHosts`.
  With a private CA too, except for those that it has already issued.
- **One typo no longer stops everything.** A `resyncInterval` such as `1d` in a
  single resource stopped the operator for all of them. It now counts as `1h` and
  causes a Warning event. Between zero and one minute, it counts as one minute. A
  malformed time in the status of a sync had the same effect, and is now refused.
- **The listener list in `status` stays while discovery cannot be trusted.** It was
  overwritten, so a tool that applies it could remove listeners in use. The
  `Discovered` condition now says what is wrong.
- **One certificate that fails no longer holds up the others.** That goes for
  creating them and for pruning.
- **Pruning waits for the replacement.** With `orphanPolicy: Prune`, a certificate
  goes only once Key Vault holds the ones that are now planned for its hostnames.
  And with `issueZoneWildcards`, none goes any more because a pass found no hostnames
  at all.
- **Resources that a policy did not create are left alone.** If one already had the
  name of a planned certificate, the policy replaced its contents. The policy now
  says Ready=False and names the command that hands the resource over.
- **A sync without `certificateName` keeps its name in Key Vault** when hostnames are
  added or removed. If the name does change, a Warning event says so.
- **A new pod is ready only when it can read everything it works on.** Before, one
  that could not replaced the working pod, and the upgrade looked fine.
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
- **The example `terraform/examples/aks` uses the import-only role.** If you applied
  an older copy of it, [create the role first](terraform/README.md#which-role), or
  leave `use_import_only_role` out.

**Before you go back to 0.1.x**

- Correct every `resyncInterval` that a Warning event complains about, and remove
  every empty one. Version 0.1.x stops when it reads one.
- Set `keyVault.certificateName` in every sync that has none, to the name in its
  `status.certificateName`. Version 0.1.x takes the first hostname of the certificate
  instead. If that has changed since, it imports under another name, and the listener
  no longer gets renewals.
- Look for `keptNames` in the status of your policies. Version 0.1.x takes these names
  off their certificate at once. If a listener still uses that certificate for one of
  them, point it at the one that `status.applicationGateway` names for it.
- With `orphanPolicy: Prune`, set `Retain` first. Version 0.1.x also deletes
  certificates that have no replacement in Key Vault.
- Remove the routes of hostnames that `status.skippedHosts` lists because a public CA would
  refuse them. Version 0.1.x asks for them, and then the CA refuses the whole certificate.

## 0.1.4

The same operator as 0.1.3 with current libraries. Nothing is issued or imported
again.

**Did you install 0.1.3 with `kubectl apply -f`,** and set the client ID by hand? The
new `install.yaml` would reset it. [This keeps it](docs/install.md#upgrade).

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
