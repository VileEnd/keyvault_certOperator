variable "resource_group_name" {
  description = "Resource group to create the operator's managed identity in."
  type        = string
}

variable "location" {
  description = "Azure region for the managed identity."
  type        = string
}

variable "key_vault_id" {
  description = <<-EOT
    Resource ID of an existing Key Vault. The role assignment is scoped to this
    vault and nothing wider -- never to the resource group or subscription.

    The vault must use RBAC (rbac_authorization_enabled = true). With the legacy
    access-policy model these role assignments have no effect and every import
    fails with a 403 that does not explain why.

    It has to be in the subscription of the azurerm provider that this module
    gets. The cluster may be in another one.
  EOT
  type        = string

  validation {
    condition     = can(regex("/providers/Microsoft.KeyVault/vaults/", var.key_vault_id))
    error_message = "key_vault_id must be a full Key Vault resource ID, not a name or URI."
  }
}

variable "oidc_issuer_url" {
  description = <<-EOT
    The AKS cluster's OIDC issuer URL, from
    azurerm_kubernetes_cluster.this.oidc_issuer_url.

    The cluster needs oidc_issuer_enabled = true and workload_identity_enabled
    = true. Set both explicitly: the default depends on the cluster's version and
    mode.
  EOT
  type        = string

  validation {
    condition     = startswith(var.oidc_issuer_url, "https://")
    error_message = "oidc_issuer_url must be the https issuer URL. An empty value usually means oidc_issuer_enabled is false on the cluster."
  }
}

variable "identity_name" {
  description = "Name of the user-assigned managed identity created for the operator."
  type        = string
  default     = "keyvault-certoperator"
}

variable "namespace" {
  description = "Kubernetes namespace the operator runs in."
  type        = string
  default     = "keyvault-certoperator-system"
}

variable "service_account_name" {
  description = <<-EOT
    Name of the operator's Kubernetes ServiceAccount. This has to match what is
    actually created in the cluster, exactly -- the federated credential's
    subject is a literal string and a mismatch fails at token exchange with
    AADSTS70021, which does not tell you the name is wrong.

    The default matches the Helm chart when the release is named
    keyvault-certoperator. The kustomize manifests under config/ create
    "keyvault-certoperator-controller-manager" instead. Pin it either way with
    the service_account_name output, which is wired into helm_values_yaml.
  EOT
  type        = string
  default     = "keyvault-certoperator"
}

variable "use_import_only_role" {
  description = <<-EOT
    Create and assign a custom role that can only read and import certificates,
    instead of the built-in Key Vault Certificates Officer. Recommended.

    Officer is the narrowest built-in role that includes import, but it also
    grants delete and purge, which this operator never uses. Creating the custom
    role needs Microsoft.Authorization/roleDefinitions/write on the vault, which
    not every pipeline identity has.

    It is off by default, because switching replaces the role assignment. Key
    Vault then refuses the operator for a few minutes, and the operator tries
    again until the new role works. On an existing installation, create the role
    first: "Which role" in the README of this module says how.
  EOT
  type        = bool
  default     = false
}

variable "import_only_role_name" {
  description = <<-EOT
    Name of the custom role. Null means "Key Vault Certificate Importer
    (<identity_name>)".

    Azure allows a role name only once per tenant. Set this if you use the module
    several times with the same identity_name, for example once per environment.
  EOT
  type        = string
  default     = null
}

variable "application_gateway_principal_id" {
  description = <<-EOT
    Principal (object) ID of the identity Application Gateway uses to read
    certificates. When set, it is granted Key Vault Secrets User on the vault.

    This must be a different identity from the operator's. The gateway reads
    /secrets/, the operator writes /certificates/; sharing one identity gives
    each of them permissions it has no use for.

    If the same configuration creates that identity, also set
    grant_application_gateway_access = true.
  EOT
  type        = string
  default     = null
}

variable "grant_application_gateway_access" {
  description = <<-EOT
    Whether to grant the role to application_gateway_principal_id. Null means yes
    if that is set.

    Terraform must know this before it creates anything. An ID that comes from an
    identity in the same configuration does not exist yet at that point, and the
    plan stops with "Invalid count argument" unless this is set.
  EOT
  type        = bool
  default     = null
}

variable "tags" {
  description = "Tags applied to resources this module creates."
  type        = map(string)
  default     = {}
}
