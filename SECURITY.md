# Security

## Report a problem

Do not describe a security problem in a public issue.

1. Open the repository's **Security** tab. If there is a **Report a vulnerability**
   button, use it. Only the maintainers can read what you write there.
2. If there is no button,
   [open an issue](https://github.com/VileEnd/keyvault_certOperator/issues/new)
   that says only that you found a security problem, and nothing about the problem
   itself. A maintainer then opens a private draft advisory and adds you to it.

## Which versions get fixes

Only the [newest release](https://github.com/VileEnd/keyvault_certOperator/releases).
To get a fix, [change the version](docs/install.md#upgrade) and nothing else.

## What the operator can reach

**In the cluster**

- Its role may read every Secret, unless you
  [name the namespaces](#four-settings-that-narrow-it). The operator asks only for
  those labelled `certsync.vileend.io/managed=true`, so it never receives the others.
  Somebody who steals its token could read all that the role allows.
- It creates, changes and deletes cert-manager `Certificate` resources and its own
  sync resources. It changes policies, but cannot create or delete them. And it writes
  events.
- It reads namespaces, Ingresses, Gateways and HTTPRoutes.
- It keeps a lease in its own namespace, so that only one replica works.
- Where metrics are on, which is always so with `install.yaml`, it may ask the API server
  whom a token belongs to and what somebody may do. That gives it no further access.

**In Azure**

- It reads and imports certificates in the vault that its role is assigned to, and
  never does more. The import-only role allows just that. The other one you can give
  it, Key Vault Certificates Officer, also allows deleting and purging them.
- It cannot read secret values or private keys back out of the vault. It has no
  rights on DNS, on the Application Gateway or on any other Azure resource.

## Four settings that narrow it

| Setting | What it stops |
|---|---|
| `azure.allowedVaults: ["my-vault"]` | A sync resource that sends a certificate, with its private key, to [somebody else's vault](docs/azure-setup.md#bounding-which-vault-the-operator-may-write-to). |
| [`secretNamespaces: ["cert-system"]`](docs/install.md#read-secrets-in-fewer-namespaces) | A stolen token that reads Secrets anywhere else in the cluster. And a sync resource anywhere else that takes a name in the vault before your policy does. |
| `azure.vaultOwnership: strict` | A sync resource that replaces a certificate which this operator did not create. Whoever may create Ingresses or routes in a namespace that a policy looks at can cause that as well, with a [hostname that leads to the same name](docs/azure-setup.md#bounding-which-certificates-the-operator-may-replace). Set it once the operator has taken over all certificates that it should. |
| The [import-only role](docs/azure-setup.md#the-operators-role) | A stolen token that deletes or purges certificates. The setup script assigns this role from 0.2.0 on. In Terraform, set `use_import_only_role = true`. |

## Two namespaces to keep others out of

- **The operator's own.** Whoever may start a pod there can give it the operator's
  ServiceAccount, and with that all of its rights, in the cluster and in Azure.
- **The `certificateNamespace` of a policy.** Whoever may write Secrets, Certificates or
  sync resources there decides which certificate goes to Key Vault, with which private key
  and under which name. That can replace what a listener serves. The operator cannot tell
  such a resource from its own, and `azure.vaultOwnership: strict` protects only
  certificates that it did not create.
