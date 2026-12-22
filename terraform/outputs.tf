output "client_id" {
  description = "Client ID of the operator's managed identity. This is azure.clientId in the chart."
  value       = azurerm_user_assigned_identity.operator.client_id
}

output "principal_id" {
  description = "Principal (object) ID of the operator's managed identity."
  value       = azurerm_user_assigned_identity.operator.principal_id
}

output "tenant_id" {
  description = "Tenant ID the identity belongs to."
  value       = azurerm_user_assigned_identity.operator.tenant_id
}

output "identity_id" {
  description = "Resource ID of the operator's managed identity."
  value       = azurerm_user_assigned_identity.operator.id
}

output "service_account_name" {
  description = "The ServiceAccount name the federated credential is bound to. Install the chart with exactly this name."
  value       = var.service_account_name
}

output "namespace" {
  description = "The namespace the federated credential is bound to."
  value       = var.namespace
}

output "federated_subject" {
  description = "The literal subject the federated credential matches. Compare against the running pod's ServiceAccount when token exchange fails."
  value       = azurerm_federated_identity_credential.operator.subject
}

output "key_vault_uri" {
  description = "Base URI of the vault the identity was granted on. Also the operator's allowlist entry."
  value       = data.azurerm_key_vault.target.vault_uri
}

output "key_vault_secret_uri_prefix" {
  description = "Prefix for the versionless secret URIs to paste into Application Gateway listeners."
  value       = "${data.azurerm_key_vault.target.vault_uri}secrets/"
}

output "helm_values_yaml" {
  description = "The chart values that have to match this module, for helm_release.values. Works with the Helm provider 2.x and 3.x."
  value = yamlencode({
    azure = {
      clientId = azurerm_user_assigned_identity.operator.client_id
      tenantId = azurerm_user_assigned_identity.operator.tenant_id
      # The vault the role assignment is scoped to. Passing it through means the
      # Azure grant and the operator's own bound come from one source and cannot
      # disagree: a resource naming any other vault fails immediately as a
      # configuration error rather than as a 403 the operator keeps retrying.
      allowedVaults = [data.azurerm_key_vault.target.vault_uri]
    }
    serviceAccount = {
      create = true
      name   = var.service_account_name
    }
  })
}

output "helm_values" {
  description = "The same values one by one, for the set blocks that the Helm provider had before 3.0. New configurations use helm_values_yaml."
  value = {
    "azure.clientId"         = azurerm_user_assigned_identity.operator.client_id
    "azure.tenantId"         = azurerm_user_assigned_identity.operator.tenant_id
    "serviceAccount.name"    = var.service_account_name
    "serviceAccount.create"  = "true"
    "azure.allowedVaults[0]" = data.azurerm_key_vault.target.vault_uri
  }
}

output "role_assigned" {
  description = "Which role the operator identity was granted on the vault."
  value       = var.use_import_only_role ? azurerm_role_definition.importer[0].name : "Key Vault Certificates Officer"
}
