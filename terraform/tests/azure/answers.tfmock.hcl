# What Azure would answer, as far as the module looks at it. Everything else is
# made up by Terraform.

mock_data "azurerm_client_config" {
  defaults = {
    subscription_id = "aaaaaaaa-0000-0000-0000-000000000000"
  }
}

mock_data "azurerm_kubernetes_cluster" {
  defaults = {
    oidc_issuer_url = "https://westeurope.oic.prod-aks.azure.com/tenant/cluster/"
  }
}

mock_data "azurerm_key_vault" {
  defaults = {
    id                         = "/subscriptions/aaaaaaaa-0000-0000-0000-000000000000/resourceGroups/my-rg/providers/Microsoft.KeyVault/vaults/my-vault"
    vault_uri                  = "https://my-vault.vault.azure.net/"
    rbac_authorization_enabled = true
  }
}

mock_resource "azurerm_user_assigned_identity" {
  defaults = {
    id           = "/subscriptions/aaaaaaaa-0000-0000-0000-000000000000/resourceGroups/my-rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/keyvault-certoperator"
    principal_id = "dddddddd-0000-0000-0000-000000000000"
    client_id    = "eeeeeeee-0000-0000-0000-000000000000"
    tenant_id    = "ffffffff-0000-0000-0000-000000000000"
  }
}
