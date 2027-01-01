# keyvault-certoperator

A Kubernetes operator for AKS that keeps wildcard TLS certificates flowing from
in-cluster issuance into **Azure Key Vault**, so **Application Gateway**
listeners can serve them and pick up renewals on their own.

It does two things:

1. **Discovers** the hostnames your cluster routes (Ingress and Gateway API
   HTTPRoute), works out which wildcard certificates cover them, and has
   **cert-manager** issue those.
2. **Syncs** the resulting certificates into Key Vault, importing only when
   something has actually changed.

You can use either half on its own.

## Why wildcards, and why not AGIC

Application Gateway Ingress Controller creates one backend pool, one backend
HTTP setting, one listener and one SSL certificate per Ingress or service. Those
all sit under Application Gateway's per-gateway ceilings — **100 backend pools,
100 backend HTTP settings, 100 active listeners, 100 SSL certificates** — which
are hard and cannot be raised by a support ticket. Around a hundred applications
you hit the wall, and it is a cliff rather than a slope: once a create is
rejected, AGIC stops reconciling the whole gateway, so unrelated changes stall
too.

> On **WAF_v2 with CRS 3.1 or older** those limits drop to **40**. Check your
> ruleset version before sizing anything.

Putting a handful of wildcard certificates on the gateway and routing everything
behind one in-cluster proxy sidesteps this entirely. Three wildcards is three
listeners, three sites, three certificates, **one** backend pool and **one**
backend HTTP setting — roughly 3% of every relevant budget, no matter how many
services sit behind the proxy.

Two things worth knowing before you commit:

- **AGIC and hand-placed listeners cannot share a gateway.** AGIC overwrites any
  configuration it does not own. If you are dropping AGIC, just never re-enable
  the add-on against that gateway.
- **Application Gateway for Containers is not the escape hatch it looks like.**
  It still caps at 100 services per AGC and it does not support Key Vault
  certificates at all — certificates must be Kubernetes Secrets.

## How it works

```
Ingress rules/TLS · Gateway listeners · HTTPRoute hostnames
        │  discovery (zone allowlist + public-suffix guard)
        ▼
WildcardCertificatePolicy ──creates──► cert-manager Certificate ──► TLS Secret
        │                                    (ACME DNS-01, Azure DNS)     │
        └──creates──► KeyVaultCertificateSync ◄───────────watches─────────┘
                              │
                              │  import only when the leaf or chain changed
                              ▼
                     Azure Key Vault certificate
                              │
                              │  versionless secret URI, polled every ~4h
                              ▼
              Application Gateway HTTPS listener
```

Issuance is delegated, not reimplemented. cert-manager already performs ACME
DNS-01 against Azure DNS with workload identity and owns renewal timing, so this
operator needs **no Azure DNS permissions at all**.

**Wildcards need no pods.** Wildcard certificates cannot use HTTP-01 — Let's
Encrypt requires DNS-01, which never touches the cluster. There is no challenge
to serve, so no pod, Service, backend or Ingress is involved in issuance.

## Quick start

Full setup guide, including troubleshooting: **[docs/azure-setup.md](docs/azure-setup.md)**.

### 1. Azure

**Terraform** ([module reference](terraform/), [complete example](terraform/examples/aks)):

```hcl
module "certoperator_identity" {
  source = "github.com/VileEnd/keyvault_certOperator//terraform?ref=v0.5.3"

  resource_group_name = "my-rg"
  location            = "westeurope"
  key_vault_id        = data.azurerm_key_vault.this.id
  oidc_issuer_url     = data.azurerm_kubernetes_cluster.this.oidc_issuer_url

  # Only read and import. Without this the operator may also delete and purge.
  use_import_only_role = true
}
```

**Or the Azure CLI:**

```bash
export SUBSCRIPTION_ID=... RESOURCE_GROUP=... CLUSTER_NAME=... KEYVAULT_NAME=...
./config/azure/setup.sh
```

Either way you get a managed identity that trusts the operator's ServiceAccount. It
may read and import certificates in this one vault, and nothing else. Azure has no
built-in role that is so narrow, so both ways create one. For that you need Owner or
User Access Administrator;
[more about the role](docs/azure-setup.md#the-operators-role).

The cluster needs `oidc_issuer_enabled` **and** `workload_identity_enabled`: set
both explicitly, because the default depends on the cluster's version and mode.
The vault must use RBAC authorization, not access policies
([check yours](docs/azure-setup.md#imports-fail-with-403-and-the-role-assignment-looks-correct)).

### 2. Install

```bash
helm upgrade --install keyvault-certoperator \
  oci://ghcr.io/vileend/charts/keyvault-certoperator --version 0.5.3 \
  --namespace keyvault-certoperator-system --create-namespace \
  --set azure.clientId=<managed-identity-client-id> \
  --set 'azure.allowedVaults={my-vault}' \
  --set serviceAccount.name=keyvault-certoperator
```

For Flux and kustomize, and to upgrade or go back, see
**[docs/install.md](docs/install.md)**.

### 3. Declare a policy

```yaml
apiVersion: certsync.vileend.io/v1alpha1
kind: WildcardCertificatePolicy
metadata:
  name: public-sites
spec:
  zones: [x.com, sub.x.com]     # required allowlist
  issuerRef:
    name: letsencrypt-dns       # must use a DNS-01 solver
    kind: ClusterIssuer
  certificateNamespace: cert-system
  keyVault:
    name: my-vault
```

### 4. Wire Application Gateway

The policy reports exactly what to configure:

```bash
kubectl get wildcardcertificatepolicy public-sites \
  -o jsonpath='{.status.applicationGateway.listeners}' | jq
```

```json
[{"hostnames": ["*.x.com", "x.com"],
  "keyVaultSecretID": "https://my-vault.vault.azure.net/secrets/wildcard-x-com"}]
```

Apply that with Terraform, Bicep or the CLI. The operator holds **no ARM
permissions** and never writes gateway configuration itself.

See [docs/application-gateway.md](docs/application-gateway.md) for the wiring
details and the failure modes worth alerting on.

## The two APIs

### `WildcardCertificatePolicy` (cluster-scoped)

Discovery and issuance. See
[config/samples](config/samples/certsync_v1alpha1_wildcardcertificatepolicy.yaml)
for a commented example.

| Field | Default | Notes |
|---|---|---|
| `zones` | — | **Required allowlist.** Nothing outside these zones is ever issued. |
| `maxCertificates` | `10` | Overflow is reported in status, not issued. A new one that is not planned any more still [counts for a day](#design-decisions-worth-knowing). |
| *(fixed)* | `100` | Names per zone. Let's Encrypt refuses more on one certificate; the overflow is reported in `status.skippedHosts`. Names in use keep their place. So a new one, even `*.x.com` or `x.com` itself, waits for a renewal at which one of them is no longer routed. If all stay in use, add a zone for the new hostname, such as `new.x.com`, and it gets a certificate of its own. |
| `discovery.ingress` | `true` | Discover from `networking.k8s.io` Ingresses. |
| `discovery.httpRoutes` | `true` | Only watched if Gateway API CRDs exist at operator start. If you write `true` yourself, they have to: without them, the policy takes nothing away. |
| `discovery.gateways` | `true` | Gateway listener hostnames. The same goes for them. See below. |
| `issueZoneWildcards` | `false` | Issue `*.<zone>` for every zone even if nothing routes it yet. |
| `discovery.namespaceSelector` | all | Narrow discovery by namespace labels. |
| `grouping` | `PerZone` | One SAN certificate per zone, or `PerWildcard`. |
| `issuerRef` | — | Referenced, never created. Must use a DNS-01 solver. |
| `certificateNamespace` | — | Where Certificates, Secrets and syncs are created. Cannot be changed; [this is how to move them](docs/install.md#move-the-certificates-to-another-namespace). |
| `orphanPolicy` | `Retain` | `Prune` also deletes no-longer-required resources. |

#### Gateway API (Envoy Gateway, Istio)

Set `discovery.ingress: false` if you route entirely through Gateway API, and
leave both Gateway API sources on:

```yaml
spec:
  discovery:
    ingress: false
    httpRoutes: true
    gateways: true
```

**Both Gateway API sources are needed, and `gateways` is the one that usually
matters.** An HTTPRoute states `spec.hostnames` only to *narrow* what its
listener already allows; leaving it empty inherits the listener's hostnames.
So in the common arrangement — one wildcard listener fronting many routes —
the hostname exists only on the `Gateway`, and reading HTTPRoutes alone
discovers nothing at all.

Listener protocol is ignored on purpose. Behind Application Gateway the
in-cluster listener is often plain HTTP, because TLS was already terminated
upstream; that is exactly the topology this operator serves, and the hostname is
still a hostname the cluster routes.

A listener with **no** hostname matches everything the gateway receives. There
is no concrete name to derive a certificate from, so it contributes nothing
rather than a guess.

Operational notes:

- Gateway API CRDs must be installed **before the operator starts** —
  controller-runtime cannot open an informer for a type the API server does not
  serve. If Gateway API is installed afterwards, the operator notices within a
  minute and restarts itself to pick it up. The startup log says which sources
  are active.
- `orphanPolicy: Prune` is guarded, but know what the guard does. Pruning is
  judged against the current discovery pass, so it is withheld when that pass
  cannot be trusted: when it found **no hostnames** or planned **no certificates
  at all** — which is indistinguishable from a selector matching nothing or every
  source switched off — or when a source the policy **explicitly** enabled was
  unavailable at startup. Each case reports `Ready=False` with reason
  `PruneWithheld` and deletes nothing, because a pruned certificate is no longer
  renewed or synced: a listener that still uses it would one day serve an expired
  one. When its hostnames are back, it continues under the same name, as long as its
  Secret is there and no other policy has taken the name. cert-manager leaves the
  Secret, unless it runs with `--enable-certificate-owner-ref`.
  `issueZoneWildcards: true` plans the wildcard of every zone without discovery, but
  all other names still depend on it. Even in a good pass, a certificate goes only
  once Key Vault holds the ones that are now planned for its hostnames, and not before
  it is a day old, unless you took its zone away.
- As long as a pass cannot be trusted, nothing that is in Key Vault leaves the
  lists in `status`, and the `Discovered` condition says why.
- Pruning leaves the issued Secret behind, because cert-manager keeps it unless
  it runs with `--enable-certificate-owner-ref`. This lists the Secrets of a
  policy; those that no `Certificate` names any more are leftovers. Each still
  reserves its name, so delete one only if no listener uses that name:

  ```bash
  kubectl get secret -n <certificateNamespace> -l certsync.vileend.io/policy=<policy>
  ```

### `KeyVaultCertificateSync` (namespaced)

One certificate, one vault. Generated by a policy, or written by hand if you
manage certificates yourself.

| Field | Default | Notes |
|---|---|---|
| `source.secretRef.name` | — | A `kubernetes.io/tls` Secret in the **same namespace**. |
| `keyVault.name` / `keyVault.vaultURL` | — | Exactly one. The name is right with a private endpoint too, which only changes DNS. `vaultURL` names the cloud as well. |
| `keyVault.certificateName` | derived | Derived from the SANs, e.g. `*.x.com` → `wildcard-x-com`. Once chosen, it stays as long as one of the SANs leads to it. |
| `syncPolicy.resyncInterval` | `1h` | Catches drift applied to Key Vault out of band. At least `1m`. A value that cannot be read, such as `1d`, counts as `1h` and causes a Warning event. |
| `syncPolicy.pkcs12Profile` | `legacy` | `legacy`, `passwordless` or `modern`. |

> **The Secret must carry `certsync.vileend.io/managed: "true"`.** The operator's
> cache only watches labelled Secrets, so an unlabelled one is invisible to it by
> design. Generated certificates get the label automatically via cert-manager's
> `secretTemplate`.

**Only one active cluster may write a certificate name in a vault.** Two of them
replace each other's certificate at every resync. Give each cluster
[a vault or a name of its own](docs/azure-setup.md#one-cluster-for-each-certificate-name).

### What the status says

`kubectl get wcp,kvcs -A` shows the state of all policies and syncs, and why one is
not ready. `kubectl describe` shows the whole message.

| Kind | Condition | True means |
|---|---|---|
| policy | `Ready` | The policy did its part: it found the hostnames and asked for the certificates. Flux waits for this one. |
| policy | `CertificatesReady` | Every certificate is issued and in Key Vault, the retained ones as well. One that `Prune` deletes as soon as it is a day old does not count. If not, the message names the first one, what is wrong with it, and where to look. |
| policy | `Discovered` | Every source could be read, so the plan is complete. |
| policy | `CertManagerAvailable` | cert-manager is installed. |
| sync | `Ready` | The certificate is in Key Vault, and Application Gateway can use it. |
| sync | `Synced` | Key Vault holds the certificate of the cluster. It may still be disabled there. |

A sync can work and still warn, for example that the intermediate is missing or that
somebody else replaced the certificate in Key Vault. The message of `Ready` says so,
and [this table](docs/azure-setup.md#a-sync-works-and-still-warns) says what to do.

A certificate that the policy no longer requires stays unless `orphanPolicy` is
`Prune`. `status.retainedCertificates` lists it with its issuer. The policy no longer
changes it, so **it expires if you remove that issuer, or if the CA refuses one of its
names**. If it refuses a name, take that off the `Certificate` yourself. Once no listener
uses it, delete its `Certificate`, its Secret and its `KeyVaultCertificateSync`.

## Monitoring

In the chart, metrics are off by default, and `metrics.enabled=true` serves them over
HTTPS on `:8443`. `install.yaml` always serves them. They are gated by TokenReview and
SubjectAccessReview; add `metrics.service.create=true` and
`metrics.serviceMonitor.enabled=true` for the Prometheus Operator to scrape them. The
Prometheus that Azure Monitor runs in AKS also needs
`metrics.serviceMonitor.apiVersion=azmonitoring.coreos.com/v1`.

If your scraper gets a 403, it lacks the permission to read them. There is a ClusterRole
for that: `install.yaml` has it, and the chart makes it with
`metrics.readerRole.create=true`. Neither can know who scrapes, so you bind it:

```bash
kubectl create clusterrolebinding certsync-metrics \
  --clusterrole=keyvault-certoperator-metrics-reader \
  --serviceaccount=<namespace>:<ServiceAccount of the scraper>
```

| Metric | Meaning |
| --- | --- |
| `certsync_certificate_not_after_timestamp_seconds` | Expiry of each synced certificate. |
| `certsync_last_success_timestamp_seconds` | When each resource last synced successfully. |
| `certsync_sync_total{result}` | Syncs by outcome: `Import`, `None` or `error`. |
| `certsync_certificates_required` | Certificates a policy currently requires. |
| `certsync_hosts_skipped` | Discovered hostnames a policy is not covering. |
| `certsync_hosts_uncovered{reason}` | The same without those outside all zones. Each one needs a look, except with the reason `ordering`: it only waits until the CA has issued the certificate. |
| `certsync_not_ready_since_timestamp_seconds{kind}` | Since when a policy or a sync is not Ready. Absent while it is. |
| `certsync_certificate_pending_since_timestamp_seconds` | Since when a certificate that a policy requires is not issued or not ready in Key Vault. Absent once it is. |

`metrics.prometheusRule.enabled=true` installs these alerts. Each one says what is wrong
and what to look at first, with the command for it.

| Alert | Fires when |
| --- | --- |
| `CertSyncCertificateExpiringSoon` | A certificate has less than 14 days left. |
| `CertSyncCertificateExpiryImminent` | It has less than 3 days left. This one is critical. |
| `CertSyncNotReady` | A sync has not been Ready for 95 minutes, so the hourly resync did not help either. |
| `CertSyncFailing` | A sync has been returning errors for 30 minutes. |
| `CertSyncStale` | A sync has not succeeded for more than 3 hours. |
| `CertSyncPolicyNotReady` | A policy has not been Ready for 35 minutes. |
| `CertSyncPolicyCertificateNotIssued` | A certificate of a policy has been pending for 105 minutes. |
| `CertSyncHostsNotCovered` | A policy has skipped a hostname in one of its zones for 30 minutes. |
| `CertSyncOperatorDown` | No running operator has been scraped for 15 minutes. This one is critical. |

`CertSyncOperatorDown` cannot tell operators apart. If the same Prometheus scrapes a
second one, or another pod that shows the same metric, the alert stays silent.

The limits for the expiry and for `CertSyncStale` are chart values. Keep
`expiryWarningDays` below a third of the lifetime of your certificates, because
cert-manager renews when that much is left. For certificates of 45 days, which Let's
Encrypt [issues from February 2028 on](https://letsencrypt.org/2025/12/02/from-90-to-45),
10 is a good value.

Without the Prometheus Operator, get the rules as a file:

```bash
helm template keyvault-certoperator \
  oci://ghcr.io/vileend/charts/keyvault-certoperator --version 0.5.3 \
  --namespace keyvault-certoperator-system --set azure.clientId=any \
  --set metrics.enabled=true --set metrics.prometheusRule.enabled=true \
  --show-only templates/prometheusrule.yaml | sed '1,/^spec:$/d; s/^  //' > rules.yaml
```

Azure Monitor does not read this file, and it ignores a `PrometheusRule`.
[Microsoft's converter](https://learn.microsoft.com/azure/azure-monitor/metrics/prometheus-rule-groups#convert-prometheus-rules-file-to-a-managed-prometheus-rule-group)
turns the file into a rule group for it. Microsoft does not say which template functions
work there, and the texts of the alerts use `humanizeDuration` and `reReplaceAll`. So
look at the text of the first alert that you get.

The endpoint is plain Prometheus exposition format, so an OpenTelemetry
Collector scrapes it with its `prometheus` receiver; nothing in the operator
needs to change for that.

## Design decisions worth knowing

**Imports are not idempotent, so the operator checks first.** Every
`ImportCertificate` call mints a new Key Vault version. Versions can never be
deleted, past 500 versions that certificate can no longer be backed up, the
throttle is 300 per 10 seconds, and each new version is a candidate Application
Gateway rotation within four hours. So each reconcile does one cheap
`GetCertificate` and imports only on a real difference. In steady state the
operator makes no writes at all. A failed import is sent again at once only if Key
Vault throttled it. After any other error the version may be stored all the same, so
the next reconcile looks first.

**The leaf thumbprint is not enough.** Key Vault's `X509Thumbprint` covers the
leaf only. When a CA rotates its intermediates — Let's Encrypt has done this
several times — the leaf stays byte-identical while the stored chain goes stale.
The operator therefore stamps a `chain-sha256` tag and compares that too. Tags
come back free on `GetCertificate`; reading the stored chain instead would need
`secrets/getSecret`, which would also expose the private key, so that permission
is never requested.

**Nothing is deleted from Key Vault.** Not on resource deletion, not under
`orphanPolicy: Prune`. An Application Gateway listener may still be serving a
certificate, and deleting or disabling the version it holds takes that listener
down.

**Discovery is fenced.** Anyone who can create an Ingress could otherwise trigger ACME
issuance and spend your Let's Encrypt rate limit. Four guards, none optional: a required
zone allowlist, a Public Suffix List check that makes `*.com` and `*.co.uk` unreachable,
a certificate cap, and a limit for how often the names of one certificate change. A name
that every public CA refuses, for example one with more than ten labels, is skipped as
well, because it would block all other names on the same certificate. Anything skipped
is reported in `status.skippedHosts` with a reason — never dropped silently.

`maxCertificates` also counts each certificate that is less than a day old and that is
not planned any more. So changing one hostname again and again does not lead to one new
certificate after the other. For the same reason, the names of one certificate change at
most once a minute, and after ten changes within 24 hours, new ones wait until the first
of these is a day old or the certificate is renewed. Before the first issuance and while
a renewal is due, they can still change after that, but only once an hour. These limits
are per certificate and per policy, and your CA counts per domain and per week. So
somebody who keeps at it for days can still use up what it allows. Look at the reason
`changes_too_often` in `certsync_hosts_uncovered`.

Whoever may create Ingresses or routes can still fill the 100 places of a zone. Then no
new name gets on its certificate, not even `*.x.com`, until the first renewal after they
are gone. `discovery.namespaceSelector` says whose hostnames count, and
`issueZoneWildcards: true` holds a place for `*.x.com` if you set it before. With very long
names, a certificate is full earlier: all of them together may have 10,000 characters, because
Key Vault refuses a certificate that is too large.

How much memory the operator needs also depends on them. It remembers only the hostnames of
an Ingress or a route, and at most the first 10,000 of one Ingress in the alphabet. If there
are more, the condition `Discovered` says so. Until you split it up, nothing is pruned and no
name leaves. The default limit of 256 MiB is enough for about 100,000 Ingresses and routes in
the whole cluster. A `ResourceQuota` on `count/ingresses.networking.k8s.io` and
`count/httproutes.gateway.networking.k8s.io` keeps each namespace far below that. If somebody
you do not trust may create Gateways, Certificates or Secrets, limit those as well.
`secretNamespaces` keeps the operator from watching Secrets anywhere else.

**A certificate keeps its name in Key Vault.** A listener refers to it by name, so
the name stays, whatever hostnames come or go. A new one is called `wildcard-x-com`
if it covers `*.x.com`, and otherwise after its first name in the alphabet.
`foo.example.com` and `foo-example.com` lead to the same name, so the second one gets a
few more characters at the end. That also works between policies with the same
`certificateNamespace`, as soon as the first certificate is issued. So give all policies
for one vault the same `certificateNamespace`, and name each zone in only one of them. Put
a zone and the zones inside it, such as `example.com` and `dev.example.com`, into the same
policy. The same zone for a second vault needs a policy with another
`certificateNamespace`.

So the names depend on which hostname came first, and the same policy in a new cluster can
come to others. [Take the Secrets along](docs/azure-setup.md#before-another-cluster-takes-over).

What a certificate is for is written on its `Certificate`, its sync resource and its Secret,
in the annotation `certsync.vileend.io/covers`. If you delete a policy, the Secrets stay,
unless cert-manager runs with `--enable-certificate-owner-ref`. By them, a policy that you
create again usually finds the certificates in its listener list. But nothing renews the
others any more. So better
[delete nothing but the policy](docs/azure-setup.md#rename-a-policy-or-create-it-again).

If a new certificate would get another name by now and you want that, take the old one away.
Keep to this order, because otherwise the operator makes it again at once:

```bash
kubectl delete -n <certificateNamespace> certificate/<name> --cascade=orphan
kubectl label -n <certificateNamespace> secret/<name>-tls certsync.vileend.io/policy-
kubectl delete -n <certificateNamespace> kvcs/<name> secret/<name>-tls
```

The next pass has a new certificate issued under a new name. Point the listener at it,
because nothing renews the old one any more. If `maxCertificates` is reached, raise it
first. If the old name comes back, the operator was at work in between. Then do it again.

If you make a zone narrower, its certificate stays as it was, because a listener may
still use the names that are no longer in the zone. What is still in it gets a new
certificate. With `orphanPolicy: Prune`, the old one goes once Key Vault has the new
one, so set `Retain` until your listeners use that.

**A certificate keeps its names until it renews.** When the last route for a
hostname disappears, the name stays on the certificate until the next renewal.
Without it the certificate would be issued again at once, and a listener that still
serves the name would break. If a name gets another certificate, for example because
it has a zone of its own now, it stays on the old one as well for as long as something
routes it. Only you know when your listener uses the new one. Let's Encrypt refuses to put
`shop.x.com` and `*.x.com` on one certificate, so in that case it gets only the wildcard,
which is enough.
`status.requiredCertificates[].keptNames` shows these names; the listener list leaves
them out. One of them may also be the reason why an issuance fails. So the unused ones
leave after a failure, and if the certificate still cannot be renewed, all of them leave
before it expires.

**A new hostname does not cost the others their certificate.** Those of a zone share one,
and a CA issues it with all of its names or not at all. If it refuses a new one, for example
because a CAA record forbids it, the certificate stays as it is, and no other new name gets
on it either. Halfway between the time when it was due and its expiry, it is renewed without
the new names, and then they get another try. `CertificatesReady` is False from the start
and shows what cert-manager says about it. A name that is on the certificate already and is
refused from then on still stops the renewal. Give that one a zone of its own, or remove its
route.

**An order that is running is left alone.** With each change of the names, cert-manager
starts the order again. So while the CA works on a certificate, its names stay as they are,
except in the first five minutes. A new hostname waits in `status.skippedHosts` until the
certificate is issued, and not longer than an hour.

**A certificate's wildcard covers exactly one label.** `*.x.com` covers `a.x.com`,
but neither `a.b.x.com` nor the bare domain `x.com`. So a deeper host gets a
wildcard for its immediate parent. The bare domain is added once something in the
cluster routes exactly that host; `issueZoneWildcards` alone does not add it.

**A listener's wildcard matches any depth**, so
[rule priority matters](docs/application-gateway.md#rules-that-bite). A listener
accepts at most **five host names**, and one serving several needs a **SAN
certificate** covering them, so `status.applicationGateway.listeners` is
pre-split to respect both rules.

**The certificate format follows Azure's stated requirements.** Full chain with
the leaf first (the root is documented as optional, which is why Let's Encrypt's
`fullchain` works); TripleDES-SHA1 encryption, which Azure names as the
maximum-compatibility choice and which is what the default `legacy` profile
produces; private key included; `contentType: application/x-pkcs12`. Switching to
`modern` produces AES-256-CBC, which the same Azure page lists as a known cause
of certificate failures — test it before adopting it. No `commonName` is set on
generated certificates, following cert-manager's explicit guidance that TLS
clients ignore it whenever SANs are present.

**Least privilege throughout.** Secrets are read-only and cache-restricted by
label, and [`secretNamespaces`](docs/install.md#read-secrets-in-fewer-namespaces)
limits the permission itself. The Azure identity is scoped to a single vault. The operator needs no
Azure DNS and no ARM permissions. Neither health probe touches Azure, so a Key
Vault outage cannot turn into a CrashLoopBackOff that also costs leader election.

## Architecture

Onion layering, dependencies pointing strictly inward:

```
cmd/manager/          composition root — the only package that knows everything
api/v1alpha1/         CRD types
internal/domain/      pure core: parsing, chain ordering, wildcard planning, the
                      import decision. No k8s, no Azure.
internal/app/         use cases + the ports they depend on
internal/infra/       adapters: Kubernetes, Azure Key Vault, PKCS#12
internal/controller/  thin Kubernetes adapters over the use cases
```

The sync workflow exists once, in `app.Syncer`. The import/skip rule exists once,
in `domain.Decide`. The host-to-certificate rule exists once, in
`domain.BuildPlan`. Everything else translates between those and Kubernetes.

## Development

[CONTRIBUTING.md](CONTRIBUTING.md) has the rules for a change. These are the commands:

```bash
make test          # unit suites + envtest controller suite
make test-race     # the same tests alone, the way CI runs them
make test-unit     # no cluster, no Azure
make test-oldest   # the controllers, on the oldest Kubernetes that the CRDs support
make lint
make check-manifests   # fail if generated files drift
make check-helm-manifests   # the same for those in the chart
make check-version # one version everywhere
make helm-lint     # the chart, with Helm 4 and Helm 3
make check-alerts  # each alert fires when it should, and only then
make tf-fmt tf-validate   # the Terraform module
make vulncheck     # known vulnerabilities that this code can reach
make run           # against a local cluster, using az-CLI credentials
```

`make run`, `make e2e`, and the targets that install or remove something (`install`,
`deploy`, `uninstall`, `undeploy`) stop unless kubectl points at a cluster on this
machine, because they can damage a live one. For any other cluster, name its context:
`make deploy CLUSTER=my-context`.

You need Go 1.21 or newer, which fetches the version named in `go.mod` by itself.
Everything else is installed into `./bin` on demand. `tools/go.mod` names the
versions of controller-gen, golangci-lint, govulncheck, kustomize and helm. Envtest,
the Gateway API and cert-manager follow `go.mod`, so the tests use what the operator
is built with.

To try a change on a cluster, run `make deploy IMG=<your-image>`, or install the
chart from `./charts/keyvault-certoperator`.

`hack/` holds the scripts for working on the project, and their tests. Nothing in it gets
into the image. Many Kubernetes projects use this name.

### Test layers

| Layer | What it runs against | Needs |
|---|---|---|
| `internal/domain` | A generated test CA covering RSA and ECDSA, PKCS#8 / PKCS#1 / SEC1 keys, wildcard SANs, out-of-order and broken chains, expired certificates | nothing |
| `internal/app` | Hand-written fakes for the four ports | nothing |
| `internal/infra/pkcs12` | Real encode/decode round trips across all three profiles | nothing |
| `internal/infra/azure` | The Azure SDK's own fake server transport, driving the real client pipeline | nothing |
| `internal/infra/kube` | controller-runtime's fake client | nothing |
| `internal/controller` | envtest: a real API server, both controllers, a fake vault | envtest binaries |
| `test/e2e` | A real cluster, the real built binary, a real HTTPS Key Vault endpoint | a cluster (`make e2e`) |
| `test/e2e` full stack | The above **plus cert-manager actually issuing** the certificate | a cluster + cert-manager (`make e2e-fullstack`) |
| `test/e2e/install.sh` | The image, the chart and `install.yaml` as they get published, new and as an upgrade | Docker (`make test-install`) |
| `hack` | The scripts that guard your cluster, set versions, publish releases and judge updates, and the rules for the workflows. Also what the chart renders | nothing; Helm for the chart (`make helm-lint`) |
| `test/alerts` | The chart's alert rules in Prometheus' own test program, with made-up metrics of healthy and broken operators | promtool (`make check-alerts`) |

Everything except the controller and e2e suites runs with no cluster and no Azure
account. The controller suite skips cleanly if the envtest binaries are missing,
so `go test ./...` is still useful on a bare checkout.

### End-to-end

```bash
make e2e          # against a cluster on this machine (k3s, kind, ...)
make e2e-cleanup
```

This runs the operator as a **separately built binary** against a real API
server, holding nothing but a token for its own ServiceAccount bound to the
ClusterRole this repo generates. That is the point: envtest reconcilers run with
admin credentials, so a missing RBAC rule is invisible there and would surface
only in production.

The Azure side is a fake Key Vault that speaks the real REST protocol over real
HTTPS. It answers an unauthenticated request with a `WWW-Authenticate` challenge
exactly as Key Vault does — which matters, because the SDK deliberately strips
the request body for that first probe so certificate material is never sent to an
endpoint it has not yet authenticated against. Serving the Entra endpoints too
means the workload identity credential genuinely runs. The fake also checks that
every upload parses as PKCS#12. That does not prove Key Vault would accept it;
only a real vault can.

It runs on `e2e-fake.vault.azure.net` mapped to loopback on port 443, because the
SDK verifies the challenge resource against the vault host and that comparison
includes any non-default port. Using a real vault hostname exercises that
verification instead of switching it off. The script adds the `/etc/hosts`
entries, removes them when it ends, and needs root to bind 443.

What this covers that envtest cannot: the generated ClusterRole is sufficient;
the Azure request is well formed on the wire (TLS, challenge, token, base64, the
certificate policy shape, tags, content type); `cmd/manager` actually wires up
and runs, label-scoped cache included.

### Full stack, with cert-manager issuing

```bash
make e2e-fullstack
```

The plain suite hand-writes the TLS Secret, so nothing before that point is
proven. This one installs cert-manager, creates a self-signed root and a CA
`ClusterIssuer` from it, and then exercises the whole pipeline with nobody
faking the middle:

```
Ingress hostnames
  -> the policy plans a covering wildcard
  -> the operator creates a cert-manager Certificate
  -> cert-manager actually issues it and writes the Secret
  -> the Secret carries the managed label, so it is inside the operator's cache
  -> the operator parses it and imports it into the mock Key Vault
```

A local CA is used rather than ACME because wildcards require a DNS-01 solver and
public DNS, and what needs proving here is everything *after* issuance. The test
asserts the certificate that reached Key Vault carries the wildcard and apex
SANs, arrived as PKCS#12 with its issuing chain, and was imported exactly once.

The assertion that matters most is in the controller suite: after the first
import, a repeatedly-reconciled unchanged certificate must produce **zero**
further imports. Key Vault versions are permanent and each one is a candidate
Application Gateway rotation, so a regression there degrades the vault quietly.

### Install and upgrade

```bash
make test-install   # needs Docker, and leaves your clusters alone
```

This builds the image, the chart and `install.yaml` under the names they get
published as, and installs them with default settings, each time into its own k3s
in a container. Then it does what a user does on an upgrade: it installs v0.1.3 and
the newest release, creates a policy and a sync, and changes nothing but the
version. The new program has to run, and both resources have to be the same as
before.

It also checks two things on the running pod. The operator becomes ready **with no
Azure reachable at all**, because a probe that depended on Key Vault would turn an
Azure outage into a CrashLoopBackOff. And the hardened pod spec (`runAsNonRoot`,
`readOnlyRootFilesystem`, no privilege escalation, the workload identity label) is
really in effect.

### Updates

Dependabot raises the versions of modules, tools, images, actions and Terraform
providers. Patch and minor updates merge by themselves once all required checks
pass. The others are assigned to the owner:

- Major versions.
- GitHub Actions, once a month. An action runs with this repository's permissions,
  so somebody has to look at it first.
- A new minor version of controller-runtime or go-pkcs12, even if another module
  brings it along. Both are below 1.0, where a minor version may change how the
  operator behaves.
- controller-gen, because it writes the CRDs. Run `make helm-manifests generate` on
  that branch, read what changes, and commit it.

`hack/dependabot-automerge.sh` decides this. Four versions are raised by hand in the
`Makefile`: Kubernetes for envtest, k3s, Terraform and Prometheus, whose promtool tests
the alert rules.

A vulnerability can become known without any change here. So CI also runs on `main`
every Monday and Wednesday, and **Scan the newest release** checks every Thursday what
people have installed. If that one fails, a new release is due.

### Cutting a release

1. Run `make set-version VERSION=x.y.z`. It writes the version into the chart, the
   installer and every example.
2. Write the section for that version in `CHANGELOG.md`.
3. Merge both into `main`.
4. In the Actions tab, run **Release** with the tag `vx.y.z`.

The workflow runs the whole CI suite on that commit and builds the chart, the
installer and the image. It signs the image, and only then publishes: the image as
`vx.y.z` and `x.y.z`, the chart, and last the tag and the GitHub release. At the end it
checks all of it logged out, the way a user gets it.

The signature exists from 0.2.0 on. It proves that this workflow built the image, and
from which commit. Anybody can check it:

```bash
gh attestation verify oci://ghcr.io/vileend/keyvault-certoperator:vx.y.z \
  --repo VileEnd/keyvault_certOperator
```

Each step first looks at what exists, and never overwrites anything. If a run
fails, open it and choose **Re-run failed jobs**. A new run would take the newest
commit of `main`, which may be another one by then. If a release is wrong, do not
repair it: release the next version.

The image name `latest` stays on v0.1.3 for good. Old installations use it, and
moving it would deploy a new version at their next restart.

## Uninstalling

Remove the operator, the `WildcardCertificatePolicy` and the
`KeyVaultCertificateSync` resources in any order. Nothing is ever deleted from Key
Vault. `helm uninstall` keeps the CRDs too (`crds.keep`), because deleting a CRD
deletes every resource of that kind.

If a resource hangs while it is being deleted, a version before 0.2.0 left a
finalizer on it. [This is how to release it](docs/azure-setup.md#uninstalling-hangs-on-delete).

## Not in scope

Deleting or disabling Key Vault certificates; writing Application Gateway
configuration via ARM; implementing ACME; managing the ACME issuer. Each of these
would need privileges the operator deliberately does not hold.

## License

MIT. See [LICENSE](LICENSE).
