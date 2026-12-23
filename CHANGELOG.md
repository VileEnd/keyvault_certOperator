# Changelog

What each version changes for you. The pull requests behind it are listed in the
[releases](https://github.com/VileEnd/keyvault_certOperator/releases).

Unless a section says otherwise, an upgrade is a new version number and nothing
else. [How to upgrade and how to go back](docs/install.md#upgrade).

## 0.2.0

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

**New**

- The image is signed. This proves that our workflow built it, and from which commit:

  ```bash
  gh attestation verify oci://ghcr.io/vileend/keyvault-certoperator:v0.2.0 \
    --repo VileEnd/keyvault_certOperator
  ```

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
