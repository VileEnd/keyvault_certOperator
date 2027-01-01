# Setting up the Azure side

Everything this operator needs from Azure, and the order to do it in. Three
paths are described — pick one:

- **[Terraform](#terraform)** — recommended if AKS is already managed as code.
- **[Azure CLI](#azure-cli)** — one script, good for trying it out.
- **[By hand](#what-the-pieces-actually-are)** — the underlying resources, if
  you are wiring this into something else.

All three produce the same four things:

1. A user-assigned managed identity for the operator.
2. A federated credential binding it to the operator's ServiceAccount.
3. A Key Vault role assignment for that identity, **scoped to the vault**.
4. A *separate* role assignment for Application Gateway's own identity.

## Prerequisites

| | Why |
|---|---|
| AKS with `oidc_issuer_enabled` **and** `workload_identity_enabled` | Without them there is no issuer to federate against. Set both explicitly: the default depends on the cluster's version and mode. |
| A Key Vault that uses **RBAC authorization** | Under the legacy access-policy model these role assignments do nothing and every import fails with an unexplained 403. [Check yours](#imports-fail-with-403-and-the-role-assignment-looks-correct). |
| cert-manager, with a DNS-01 issuer | Wildcards cannot use HTTP-01. The operator creates `Certificate` resources; cert-manager does the issuing and owns renewal. |
| An Application Gateway you configure yourself | The operator holds no ARM permissions and never writes gateway config. |

## Terraform

```hcl
data "azurerm_kubernetes_cluster" "this" {
  name                = "my-aks"
  resource_group_name = "my-rg"
}

data "azurerm_key_vault" "this" {
  name                = "my-vault"
  resource_group_name = "my-rg"
}

module "certoperator_identity" {
  source = "github.com/VileEnd/keyvault_certOperator//terraform?ref=v0.5.3"

  resource_group_name = "my-rg"
  location            = "westeurope"
  key_vault_id        = data.azurerm_key_vault.this.id
  oidc_issuer_url     = data.azurerm_kubernetes_cluster.this.oidc_issuer_url

  # Only read and import. Without this the operator may also delete and purge.
  use_import_only_role = true

  # Optional: grant the gateway's identity Key Vault Secrets User at the same time.
  application_gateway_principal_id = azurerm_user_assigned_identity.appgw.principal_id
  grant_application_gateway_access = true
}

resource "helm_release" "certoperator" {
  name             = "keyvault-certoperator"
  namespace        = module.certoperator_identity.namespace
  create_namespace = true

  repository = "oci://ghcr.io/vileend/charts"
  chart      = "keyvault-certoperator"
  version    = "0.5.3"

  values = [module.certoperator_identity.helm_values_yaml]
}
```

This needs v0.2.0 or newer. Older versions of the module know neither
`helm_values_yaml` nor `grant_application_gateway_access`.

- **`helm_values_yaml`** hands the client ID, the ServiceAccount's name and the
  allowed vault to the chart. Do not write them by hand: a ServiceAccount name
  that differs from the one Azure trusts is the most common way this setup fails;
  see [Troubleshooting](#troubleshooting).
- **`use_import_only_role`** creates a role of its own, because
  [every built-in one](#the-operators-role) that can import can also delete. For
  that you need Owner or User Access Administrator on the vault. On an existing
  installation, [switch in two steps](../terraform/README.md#which-role). Key Vault
  refuses the operator for some minutes, and it tries again until the new role works.
- **`grant_application_gateway_access`** is needed when the same configuration
  creates the gateway's identity. Without it the first plan stops with
  `Invalid count argument`.

The vault has to be in the subscription of the `azurerm` provider that the module
gets. If the cluster is in another one,
[pass the module the vault's provider](../terraform/README.md#prerequisites).

Full module reference and a complete example: [`terraform/`](../terraform).

## Azure CLI

```console
$ export SUBSCRIPTION_ID=... RESOURCE_GROUP=... CLUSTER_NAME=... KEYVAULT_NAME=...
$ config/azure/setup.sh
```

The script

1. turns on the OIDC issuer and workload identity, if the cluster has them off,
2. creates the identity and lets the operator's ServiceAccount use it,
3. gives it [a role that can only read and import](#the-operators-role),
4. prints the `helm upgrade` command to run, with the client ID, the
   ServiceAccount's name and the allowed vault filled in.

You need the rights to do all this. Owner of the subscription has them.

You can run it again at any time: what exists stays as it is, and only what is
missing is added. For a second cluster in the same resource group, run it with that
cluster's name. Azure then trusts both.

If an earlier version of the script gave the identity Key Vault Certificates
Officer, it keeps that role. The script adds the narrower one and prints the command
that removes the broad one.

## What the pieces actually are

### The operator's identity

A user-assigned managed identity, federated to one ServiceAccount in one
namespace of one cluster. The subject is matched as a literal string:

```
system:serviceaccount:keyvault-certoperator-system:keyvault-certoperator
```

The audience is `api://AzureADTokenExchange` — fixed across every Azure cloud,
including sovereign ones. It is not a placeholder.

Workload identity also needs **both** of these on the workload, and the chart
sets both: the `azure.workload.identity/client-id` annotation on the
ServiceAccount, and the `azure.workload.identity/use: "true"` label on the pod.
Without the label the webhook skips the pod entirely and the operator fails at
its next restart rather than at deploy time.

Without a client ID the operator does not start, and its log names both. The zeros
in the [kustomize install](install.md#kustomize) are a placeholder and count as none.

### The operator's role

The operator needs two rights on the vault, and no others:

- `Microsoft.KeyVault/vaults/certificates/read`
- `Microsoft.KeyVault/vaults/certificates/import/action`

No built-in role is that narrow. The narrowest one that can import, **Key Vault
Certificates Officer**, can also delete and purge, which this operator never does.
So use a role with just these two rights:
[`keyvault-import-only-role.json`](../config/azure/keyvault-import-only-role.json).
The setup script creates and assigns it, and so does the Terraform module with
`use_import_only_role = true`. Without that line the module assigns Officer, and so
does the script with `USE_CUSTOM_ROLE=0`.

To create a role you need Owner or User Access Administrator. If you have neither,
the script stops and prints the command that somebody who has one can run for you,
once. A role's name can exist only once in a tenant. If another subscription uses it
already, set `CUSTOM_ROLE_NAME` for the script, or `import_only_role_name` for the
module.

The read is load-bearing. `ImportCertificate` is **not idempotent**: every call
mints a permanent version, versions can never be deleted, past 500 versions that
certificate can no longer be backed up, and each one is a candidate for
Application Gateway's rotation poll. The operator reads before writing so that a
steady state performs no writes at all.

Note what is *not* granted: `secrets/getSecret`. The operator never reads
certificate material back out of the vault, so it never needs the permission
that would expose private keys.

### Application Gateway's identity

A **different** identity, with a **narrower** role: **Key Vault Secrets User**.

The gateway reads the certificate through `/secrets/`, not `/certificates/`, so
Secrets User is the minimum. Key Vault Certificate User also works but grants
more. Never share one identity between the operator and the gateway — the
operator writes certificates, the gateway only reads the secret behind one.

### Bounding which vault the operator may write to

**Always set the list of vaults the operator may use.** Every resource names its
own vault, and `vaultURL` accepts any Key Vault host:

```yaml
azure:
  allowedVaults: ["my-vault"]
```

A resource naming any other vault then fails immediately with
`Ready=False, Reason=ConfigInvalid`, and nothing is issued for it. Names and full
URLs are equivalent, so `my-vault` and `https://my-vault.vault.azure.net` both
work. The values from the Terraform module and the command that the setup script
prints already name the vault that the operator's role is for.

The list is empty by default, and empty means *any* vault that lets the
operator's identity in. Your role assignment lets it into your vault, but it
cannot stop others from letting it into theirs. So without the list, somebody who
may create vaults in your tenant can have your certificates sent to them:

1. They create a vault with access policies, for which Contributor is enough, and
   allow the operator's identity to read and import certificates there.
2. They create a `KeyVaultCertificateSync` that names this vault, in the
   namespace that holds your certificate.
3. The operator imports your certificate **with its private key** into their
   vault, where they can read it.

It works only with vaults in your own tenant. With the list set, step 3 does not
happen.

A resource that names a wrong vault by mistake is harmless but noisy without the
list: Azure answers 403, which looks like a passing fault, so the operator tries
again for as long as the resource exists.

### Bounding which certificates the operator may replace

The allowlist bounds *which vault*. Which certificate inside it is bounded
separately: the name is also chosen by whoever writes the resource, and a
listener serves whatever is stored under the name it was given. So a sync will
not import over a certificate that was synced from a different Secret. One the
operator never touched -- uploaded by hand -- is still adopted, which is how an
existing certificate is taken over.

That does not take a sync resource of somebody else. A policy names a new certificate after
its hostnames. So whoever may create Ingresses or routes in a namespace that the policy looks
at can choose one that leads to the name of a certificate uploaded by hand, and the new one
may have fewer names. Once the operator has taken over all certificates that it should, close
that:

```yaml
azure:
  vaultOwnership: strict
```

A name that is still free goes to the first sync that asks for it, and a policy that needs
it later is refused. So if others may create a `KeyVaultCertificateSync` somewhere in your
cluster, name the namespaces that count in
[`secretNamespaces`](install.md#read-secrets-in-fewer-namespaces).

### One cluster for each certificate name

Only one active cluster may write a certificate name in a vault. Two clusters with
the same manifests have two different certificates for the same name, and each of
them replaces the other's at every resync. The listener switches back and forth, and
every import adds a version that stays for good. The tags do not stop it, because
both clusters read a Secret with the same name. The sync warns with
[`ReplacedInVault`](#a-sync-works-and-still-warns).

Give each cluster a vault of its own, or its own `certificateName`. Do not apply the
policy in a standby cluster before you switch over to it.

### Before another cluster takes over

The names in Key Vault depend on which hostname came first. So the same policy in a new
cluster can come to other names. Then nothing renews a certificate that a listener uses, or
it gets one for other hostnames. The Secrets say what each name is for, so take them along:

1. If the old cluster runs a version before 0.5.1, upgrade it and wait until `CERTS READY`
   is True again. The older ones do not write on a Secret what it is for.
2. Create the `certificateNamespace` in the new cluster and copy the Secrets into it:

   ```bash
   kubectl --context <old> get secret -n <certificateNamespace> \
     -l certsync.vileend.io/policy=<policy> -o json |
     jq 'del(.items[].metadata["resourceVersion", "uid", "creationTimestamp", "managedFields", "ownerReferences"])' |
     kubectl --context <new> create -f -
   ```

3. Save the list of the policy. Every listener has to use the certificate that is named
   there for its hostname, because nothing renews the retained ones from now on:

   ```bash
   kubectl --context <old> get wcp <policy> \
     -o jsonpath='{.status.applicationGateway.listeners}' | jq > listeners.json
   ```

4. Delete the policy in the old cluster. If Flux applies it there, delete it in Git, or it
   comes back. What is in Key Vault stays there.
5. Create the policy in the new cluster with the same `zones` and `grouping`, and compare its
   list with the saved one. If a name differs, point the listener at the new one. If a
   hostname is missing because `maxCertificates` is reached, raise that.

### Rename a policy, or create it again

If you delete a policy, its `Certificate`s and sync resources go with it. A policy with the
same name usually finds those in its listener list again, by their Secrets, but nothing
renews the others any more. So delete nothing but the policy:

1. Save the list of the policy. If Flux applies the policy, stop it with
   `flux suspend kustomization <name>`:

   ```bash
   kubectl get wcp <old name> \
     -o jsonpath='{.status.applicationGateway.listeners}' | jq > listeners.json
   ```

2. Delete the policy. Everything that it made stays and is renewed:

   ```bash
   kubectl delete wcp <old name> --cascade=orphan
   ```

3. If the next one gets another name, write that on everything, and then also where
   cert-manager takes the labels of a Secret from. Both commands print a line for each object:

   ```bash
   kubectl label certificate,kvcs,secret -n <certificateNamespace> --overwrite \
     -l certsync.vileend.io/policy=<old name> certsync.vileend.io/policy=<new name>
   kubectl patch -n <certificateNamespace> --type merge \
     -p '{"spec":{"secretTemplate":{"labels":{"certsync.vileend.io/policy":"<new name>"}}}}' \
     $(kubectl get certificate -n <certificateNamespace> \
       -l certsync.vileend.io/policy=<new name> -o name)
   ```

4. Create the policy with the same `zones` and `grouping`. They tell it which certificates are
   its own, so change them only afterwards. Compare its list with the saved one. If a name
   differs, point the listener at the new one. If a hostname is missing because
   `maxCertificates` is reached, raise that. With Flux, commit the change and run
   `flux reconcile source git <source>` and then `flux resume kustomization <name>`.

The new policy does not own the retained certificates. If you delete it one day, they stay and
are renewed, until you delete them as well:

```bash
kubectl delete certificate,kvcs -n <certificateNamespace> \
  -l certsync.vileend.io/policy=<name>
```

### Sovereign clouds

A bare vault name is resolved against a DNS suffix, and the suffix differs per
cloud: `vault.azure.net`, `vault.usgovcloudapi.net`, `vault.azure.cn`. Set the
cloud once on the operator rather than on every resource:

```yaml
azure:
  cloud: AzureUSGovernmentCloud
```

It applies to `allowedVaults` above and to any resource that does not set
`spec.keyVault.cloud` of its own. Getting it wrong is not a soft failure: the
allowlist entry resolves to a host no resource can ever match, and
`ErrVaultNotAllowed` is deliberately not retryable, so every certificate fails
permanently with `ConfigInvalid`.

A resource may still override it: `spec.keyVault.cloud` wins where it is set, and
`spec.keyVault.vaultURL` names the cloud itself.

### Networking

If the vault has network ACLs, add the gateway's subnet **explicitly** — with
the `Microsoft.KeyVault` service endpoint — or use a private endpoint with the
`privatelink.vaultcore.azure.net` zone linked.

A private endpoint only changes where the vault's name leads to. The name stays, so
`keyVault.name` and `allowedVaults` are the same with and without one. A URL that
ends in `vaultcore.azure.net` counts as the same vault.

Do not rely on the trusted-services bypass. Microsoft's own documentation
disagrees with itself about whether Application Gateway qualifies, and the more
specific troubleshooting guidance says to allow the subnet. The AKS node subnet
needs its own path to the vault too; the operator's pod is definitely not a
trusted service.

## Order of operations

Terraform cannot express this dependency for you, because the middle step
happens inside the cluster:

1. **Apply the identity, RBAC and [the operator](install.md).**
2. **Apply a `WildcardCertificatePolicy`** and wait for cert-manager to issue.
   For a DNS-01 wildcard this takes minutes, not seconds.
3. **Read the versionless URI** the operator reports:
   ```console
   $ kubectl get keyvaultcertificatesync -A \
       -o custom-columns=NAME:.metadata.name,URI:.status.secretIdentifier
   ```
4. **Point the listener at it**, and only now apply that part of your gateway
   configuration.

Doing step 4 first fails: a listener cannot reference a Key Vault certificate
that does not exist yet.

The URI must be the **versionless** one. A versioned URI permanently disables
the four-hourly automatic rotation, which is the entire reason for keeping the
certificate in Key Vault rather than uploading it to the gateway.

## Troubleshooting

### Every Key Vault call fails with AADSTS70021 or AADSTS700213

The federated subject does not match the ServiceAccount that exists. This is the
most common failure and nothing warns you about it — the operator starts fine
and reports ready.

The two install paths produce different names:

| Install | ServiceAccount |
|---|---|
| Helm, release named `keyvault-certoperator` | `keyvault-certoperator` |
| [kustomize](install.md#kustomize) | `keyvault-certoperator-controller-manager` |

Compare them directly:

```console
$ kubectl get sa -n keyvault-certoperator-system
$ az identity federated-credential list \
    --identity-name keyvault-certoperator -g my-rg \
    --query "[].subject" -o tsv
```

**AADSTS700213** specifically means the *subject* did not match, which is this.
**AADSTS700211** means the *issuer* did not — usually the cluster was recreated
and its OIDC issuer URL changed. Run the setup script or `terraform apply` again,
and Azure trusts the new one.

### It fails for the first few minutes after creating the identity, then works

Expected. Federated identity credentials take time to propagate across a region,
and Microsoft documents that a token request made minutes after creating one can
fail with AADSTS70021 while caches still hold old data. The operator retries
with backoff. Do not go looking for a misconfiguration on a brand-new identity.

### A sync resource sits on SourceNotFound and the Secret plainly exists

If the message names a **temporary certificate**, the real one is not issued yet.
With the annotation `cert-manager.io/issue-temporary-certificate`, cert-manager fills
the Secret with a certificate of its own first. No client trusts it, so the operator
waits. `kubectl describe certificate` says what holds up the real one.

Otherwise the Secret is missing the label `certsync.vileend.io/managed=true`.

This looks like a bug and is not one. The operator's Secret cache is scoped by
that label **at the watch level**, not filtered afterwards:

```go
&corev1.Secret{}: {
    Label:     controller.ManagedSecretSelector(),
    Transform: cache.TransformStripManagedFields(),
},
```

An unlabelled Secret is never transmitted to the operator at all, so from its
point of view the Secret genuinely does not exist. That is the same mechanism
that keeps unrelated private keys out of the operator's memory, so it is worth
keeping — but it does mean the failure reads as "missing" rather than
"not permitted".

How the label gets there depends on where the Secret came from:

| Source | What to do |
|---|---|
| Generated by a `WildcardCertificatePolicy` | Nothing. The operator sets `secretTemplate` on the Certificates it creates. |
| A cert-manager `Certificate` you wrote | Add `spec.secretTemplate.labels`. Applies to the existing Secret without re-issuing. |
| certbot, `kubectl create secret tls`, External Secrets | `kubectl label secret <name> certsync.vileend.io/managed=true` |

For your own Certificate:

```yaml
spec:
  secretName: api-example-com-tls
  secretTemplate:
    labels:
      certsync.vileend.io/managed: "true"
```

No re-issuance is needed. cert-manager reconciles `secretTemplate` onto an
already-issued Secret through its post-issuance policy chain
(`SecretSecretTemplateMismatch`), so adding it to an existing Certificate
applies the label without a new ACME request and without spending rate limit.

Note this is per-Certificate and entirely declarative: there is no webhook and
no hook into cert-manager. Certificates written by anyone else are unaffected,
and cert-manager has no knowledge of this operator.

### A resource reports SourceInvalid

The Secret cannot be used as it is, and the message says why:

- It is not of type `kubernetes.io/tls`.
- `tls.crt` or `tls.key` is missing, empty, or not readable.
- The key does not belong to the certificate.
- The certificate has no DNS names.
- The key is neither RSA nor ECDSA, or it is an RSA key with more than 4096 bits. Key Vault
  does not take such a key. For a cert-manager `Certificate`, set `privateKey.algorithm` to
  `RSA` or `ECDSA`, and for RSA a `privateKey.size` of at most 4096.
- Key Vault refuses the certificate. The message ends in its own words.
  [Microsoft lists](https://learn.microsoft.com/azure/key-vault/keys/about-keys#key-types-and-protection-methods)
  RSA keys with 2048, 3072 or 4096 bits, and ECDSA keys on the curves P-256, P-384 and
  P-521. It also refuses a certificate that is too large. That can happen with many very long
  hostnames. Remove the routes of some of them.
- No Secret can have the name in `spec.source.secretRef`. Only lower-case letters,
  digits, hyphens and dots are possible. A new resource with such a name is refused.

As soon as the Secret or the resource changes, the operator tries again.

### A resource reports ConfigInvalid naming a namespace

The operator may not look there. The message names the setting that says so,
`watchNamespaces` or `secretNamespaces`, and what it holds. Add the namespace, or move
the resource.

### A resource reports ConfigInvalid naming a vault

The vault is outside `azure.allowedVaults`. Either the resource names the wrong
vault, or the allowlist is missing one the identity legitimately holds a role
on. The condition message names both the vault requested and the permitted set.

If the message is about the name or the URL itself, no vault can have that address.
It is `https://<name>.vault.azure.net`, or the host of your cloud, and the name has
3 to 24 letters, digits and hyphens.

### A resource reports VaultCertificateNotOwned

The Key Vault certificate it names is already synced from a different Secret
(the message says which), or -- under `vaultOwnership: strict` -- was not
created by this operator at all. Nothing was written, and the listener keeps
what it serves.

Give the resource a `certificateName` of its own. If the certificate really is
moving to a new Secret or namespace, hand it over instead. The message ends in
the command to run; it looks like this:

```console
$ az keyvault certificate set-attributes \
    --id https://my-vault.vault.azure.net/certificates/wildcard-x-com \
    --tags managed-by=keyvault-certoperator source-namespace=certs source-secret=wildcard-x-com-tls
```

Run it yourself, with Key Vault Certificates Officer on the vault; the operator's
import-only role may not change tags. At its next resync, within about an hour,
the operator imports the new Secret's certificate once, as a new version under
the same name. The listener follows at its next poll and is never without a
certificate. Tags of your own are gone after that, because an import sets only
the operator's.

The old sync resource is refused from then on. Delete it when it suits you; the
certificate stays in Key Vault.

**Do not delete the certificate in Key Vault to free its name.** The listener
reading it goes down, and the name stays taken while the certificate is
soft-deleted.

### A resource reports VaultConflict

Key Vault refused the import with 409. Its own text is at the end of the message and
usually says which of these it is.

**A soft-deleted certificate still holds the name.** Reading it answers "not found",
writing it is refused. Recover it yourself, with Key Vault Certificates Officer on
the vault. The operator never does that, and its import-only role does not allow it:

```console
$ az keyvault certificate recover --vault-name my-vault -n wildcard-x-com
```

At its next resync the operator brings it up to date. If it is the right certificate,
but disabled, the resource reports
[`DisabledInVault`](#synced-is-true-but-ready-is-false-reason-disabledinvault). If it
belongs to another Secret, the resource reports `VaultCertificateNotOwned`; hand it over
as described above.

**A key or a secret already uses the name.** A certificate needs a key and a secret of
its own name. Give the resource another `certificateName`.

**Another operation on the name is still running**, for example a certificate that
somebody requested in the portal. Wait until it is finished, or cancel it.

The operator tries again at its next resync. By default that is within about 66
minutes.

### Synced is True but Ready is False, reason DisabledInVault

The certificate in Key Vault is the right one — every thumbprint matches — but
the version is **disabled**, and Application Gateway cannot read a disabled
version. This is the one state where "the vault holds it" and "the listener is
serving it" come apart, so it is reported rather than rolled up into Ready.

Enable it again, then [bring the listener back](#the-listener-went-down):

```console
$ az keyvault certificate set-attributes --vault-name my-vault -n wildcard-x-com --enabled true
```

Do not delete it to get a fresh import: the listener would stay down, and the
name would be taken by the soft-deleted certificate.

The operator does not enable it by itself. Importing would mint a new enabled
version, which quietly undoes a deliberate act on a security-sensitive object —
and if whatever disabled it does so again, that repeats once per reconcile.

A renewal is imported all the same, as a new and enabled version. The resource is
Ready again and warns once with `ReplacedDisabledVersion`.

### A sync works and still warns

The certificate in Key Vault is the right one, and something about it needs a look.
The message of `Ready` names every warning, and each of them is also a Warning event,
at every pass until it is gone. Only `DisabledInVault` sets `Ready` to False.

| Warning | What it means | What to do |
|---|---|---|
| `DisabledInVault` | The version in Key Vault is disabled, so Application Gateway cannot serve it. | [Enable it again](#synced-is-true-but-ready-is-false-reason-disabledinvault). |
| `ReplacedDisabledVersion` | The version in Key Vault was disabled. An import replaced it with a new, enabled one. | Nothing, if it was a mistake. If somebody disabled it on purpose, disable the new version as well. |
| `ReplacedInVault` | Somebody else replaced the certificate since the last sync, most likely a second cluster. The operator imported its own again. | Let [only one cluster](#one-cluster-for-each-certificate-name) write the name. |
| `OwnedByAnotherSource` | The certificate matches, but it belongs to another Secret. Under `vaultOwnership: strict`, this is also said of one that the operator never imported. The next renewal will be refused. | The same as for [VaultCertificateNotOwned](#a-resource-reports-vaultcertificatenotowned), but before anything expires: run the command at the end of the message, or give the resource a `certificateName` of its own. |
| `IncompleteChain` | The issuer of the certificate is not in `tls.crt`. Clients that do not know it refuse the connection. | If it is an intermediate, add its certificate there, below the first one. If it is a root that your clients trust, nothing. |
| `ExpiryRegression` | The Secret holds a certificate that expires before the one in Key Vault. It was imported all the same. | Find out what wrote the Secret, for example a restored backup. |

### Imports fail with 403 and the role assignment looks correct

Check that the vault has RBAC authorization enabled. Under the legacy
access-policy model, role assignments are simply ignored.

```console
$ az keyvault show -n my-vault --query properties.enableRbacAuthorization
```

### The listener went down

Application Gateway silently disables a listener whose certificate it can no
longer fetch. To bring it back:

1. Fix the cause in Key Vault. Enable or recover the certificate, give the
   gateway's identity its role back, or open the network path.
2. Make the gateway look again. On its own it does so every four hours, but any
   change to the gateway forces a check at once, even a tag:

   ```console
   $ az network application-gateway update -g my-rg -n my-appgw \
       --set tags.vaultCheck=$(date +%FT%T)
   ```

   If Terraform manages the gateway, change a tag there.
3. Confirm in the gateway's Resource Health that the listener is back.

With a handful of wildcard listeners, one Key Vault misconfiguration takes down a
large share of traffic this way. Alert on the gateway's Resource Health, and on
`certsync_certificate_not_after_timestamp_seconds` — the metric that catches
"operator running but certificates going stale", which reconcile counters
cannot.

### Uninstalling hangs on delete

Versions before 0.2.0 put a finalizer on every policy and every sync, and only a
running operator removes it. Version 0.2.0 takes it off when it starts, and sets
none itself. So this happens only if you removed an older version before its
resources. Release the policies first. Their sync resources are then deleted too,
and need the second command:

```console
$ kubectl patch wildcardcertificatepolicy <name> \
    --type=merge -p '{"metadata":{"finalizers":null}}'
$ kubectl patch keyvaultcertificatesync <name> -n <ns> \
    --type=merge -p '{"metadata":{"finalizers":null}}'
```

Nothing is ever deleted from Key Vault by either path. A listener may still be
serving the certificate.
