# Azure-side wiring for keyvault-certoperator.
#
# Scope is deliberately narrow: this module creates the operator's identity and
# the one role assignment it needs, and nothing else. It does not create the
# Key Vault, touch the vault's network rules, or install the chart -- all three
# are usually owned by someone else, and a module that fights the vault's owner
# over network_acls is worse than no module. See examples/aks for the whole
# picture assembled from parts.

data "azurerm_client_config" "current" {}

# Reading the vault back gives us its URI for the allowlist, and fails the plan
# early with a clear message if key_vault_id points at something that is not a
# vault or is not visible to this identity.
data "azurerm_key_vault" "target" {
  name                = reverse(split("/", var.key_vault_id))[0]
  resource_group_name = split("/", var.key_vault_id)[4]

  lifecycle {
    # The provider looks in its own subscription only, and would say that the
    # vault does not exist.
    precondition {
      condition     = lower(split("/", var.key_vault_id)[2]) == lower(data.azurerm_client_config.current.subscription_id)
      error_message = "The vault is in subscription ${split("/", var.key_vault_id)[2]}, but this module's azurerm provider works in ${data.azurerm_client_config.current.subscription_id}. Give the module a provider for the vault's subscription, and a resource group there for the identity."
    }
  }
}

# A warning and not an error, because the identity can also get its access
# through an access policy, outside of this module.
check "vault_uses_rbac" {
  assert {
    condition     = data.azurerm_key_vault.target.rbac_authorization_enabled
    error_message = "The vault ${data.azurerm_key_vault.target.name} uses access policies and ignores role assignments. Without a policy for the operator's identity, every import fails with a 403."
  }
}

resource "azurerm_user_assigned_identity" "operator" {
  name                = var.identity_name
  resource_group_name = var.resource_group_name
  location            = var.location
  tags                = var.tags
}

# Binds the identity to one ServiceAccount in one namespace of one cluster.
# The subject is matched as a literal string: if the ServiceAccount is renamed,
# or the chart is installed under a different release name, this silently stops
# matching and every Key Vault call fails token exchange.
resource "azurerm_federated_identity_credential" "operator" {
  name                      = "${var.identity_name}-${var.namespace}"
  user_assigned_identity_id = azurerm_user_assigned_identity.operator.id
  issuer                    = var.oidc_issuer_url
  subject                   = "system:serviceaccount:${var.namespace}:${var.service_account_name}"

  # Fixed across every Azure cloud, including sovereign ones. Not a placeholder.
  audience = ["api://AzureADTokenExchange"]
}

# Key Vault Certificates Officer is the narrowest built-in role that carries
# certificates/import, but it also grants delete and purge. This custom role is
# the actual set of actions the operator performs: import, and the read it does
# first so it can skip importing when nothing changed.
#
# That read matters for more than tidiness. ImportCertificate is not
# idempotent -- every call mints a permanent version, versions cannot be
# deleted, and past 500 versions that certificate can no longer be backed up.
resource "azurerm_role_definition" "importer" {
  count = var.use_import_only_role ? 1 : 0

  name        = coalesce(var.import_only_role_name, "Key Vault Certificate Importer (${var.identity_name})")
  scope       = var.key_vault_id
  description = "Import certificates into Key Vault and read their metadata. No delete, no purge, no access to secret values."

  permissions {
    actions = []
    data_actions = [
      "Microsoft.KeyVault/vaults/certificates/import/action",
      "Microsoft.KeyVault/vaults/certificates/read",
    ]
    not_actions      = []
    not_data_actions = []
  }

  assignable_scopes = [var.key_vault_id]
}

resource "azurerm_role_assignment" "operator" {
  scope        = var.key_vault_id
  principal_id = azurerm_user_assigned_identity.operator.principal_id
  # A freshly created managed identity may not have replicated through Entra
  # yet. Without this the apply fails with PrincipalNotFound, and a second
  # apply "fixes" it -- a confusing first experience for something that is not
  # actually broken. Valid only because this principal really is a service
  # principal; it fails for other principal types.
  skip_service_principal_aad_check = true

  role_definition_name = var.use_import_only_role ? null : "Key Vault Certificates Officer"
  role_definition_id   = var.use_import_only_role ? azurerm_role_definition.importer[0].role_definition_resource_id : null
}

# Application Gateway reads the certificate through /secrets/, not
# /certificates/, so Secrets User is the minimum. Certificate User also works but
# grants more.
resource "azurerm_role_assignment" "application_gateway" {
  # Terraform has to know the count before it creates anything. Whether the ID of
  # an identity that does not exist yet is null, it cannot know.
  count = coalesce(var.grant_application_gateway_access, var.application_gateway_principal_id != null) ? 1 : 0

  scope                            = var.key_vault_id
  principal_id                     = var.application_gateway_principal_id
  skip_service_principal_aad_check = true
  role_definition_name             = "Key Vault Secrets User"
}
