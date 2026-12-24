# What the module asks Azure for. There is no Azure here: the provider is a
# stand-in that accepts everything. "make tf-validate" runs this.

mock_provider "azurerm" {
  source = "./tests/azure"
}

variables {
  resource_group_name = "my-rg"
  location            = "westeurope"
  key_vault_id        = "/subscriptions/aaaaaaaa-0000-0000-0000-000000000000/resourceGroups/my-rg/providers/Microsoft.KeyVault/vaults/my-vault"
  oidc_issuer_url     = "https://westeurope.oic.prod-aks.azure.com/tenant/cluster/"
  tags                = { team = "web" }
}

run "defaults" {
  command = plan

  assert {
    condition     = azurerm_role_assignment.operator.role_definition_name == "Key Vault Certificates Officer"
    error_message = "Another default role replaces the role assignment of everybody who upgrades. Key Vault refuses the operator until the new one works."
  }
  assert {
    condition     = length(azurerm_role_assignment.application_gateway) == 0
    error_message = "A role for the gateway, although nobody named the gateway."
  }
  assert {
    condition     = length(azurerm_role_definition.importer) == 0
    error_message = "A role of our own, although nobody asked for it. Not everybody may create one, and then the upgrade fails."
  }
  assert {
    condition = (
      azurerm_user_assigned_identity.operator.name == "keyvault-certoperator" &&
      azurerm_user_assigned_identity.operator.resource_group_name == var.resource_group_name &&
      azurerm_user_assigned_identity.operator.location == var.location &&
      azurerm_user_assigned_identity.operator.tags == var.tags &&
      azurerm_role_assignment.operator.scope == var.key_vault_id &&
      azurerm_federated_identity_credential.operator.name == "keyvault-certoperator-keyvault-certoperator-system" &&
      azurerm_federated_identity_credential.operator.subject == "system:serviceaccount:keyvault-certoperator-system:keyvault-certoperator"
    )
    error_message = "This changes or replaces what everybody who upgrades already has."
  }
  assert {
    condition = (
      azurerm_federated_identity_credential.operator.issuer == var.oidc_issuer_url &&
      toset(azurerm_federated_identity_credential.operator.audience) == toset(["api://AzureADTokenExchange"])
    )
    error_message = "Azure trusts other tokens than the ones that the cluster makes for the operator."
  }
  assert {
    condition     = azurerm_role_assignment.operator.skip_service_principal_aad_check
    error_message = "The first apply fails, because Entra does not know the new identity everywhere yet."
  }
}

run "gateway_named_by_its_id" {
  command = plan
  variables {
    application_gateway_principal_id = "bbbbbbbb-0000-0000-0000-000000000000"
  }

  assert {
    condition     = length(azurerm_role_assignment.application_gateway) == 1
    error_message = "The gateway loses its role in an upgrade, and with it its listeners."
  }
  assert {
    condition = (
      azurerm_role_assignment.application_gateway[0].principal_id == var.application_gateway_principal_id &&
      azurerm_role_assignment.application_gateway[0].role_definition_name == "Key Vault Secrets User" &&
      azurerm_role_assignment.application_gateway[0].scope == var.key_vault_id
    )
    error_message = "The gateway gets more or less than the right to read the secrets of this vault, or somebody else gets it."
  }
  assert {
    condition     = azurerm_role_assignment.application_gateway[0].skip_service_principal_aad_check
    error_message = "The first apply fails if the gateway's identity is new as well."
  }
}

run "gateway_access_turned_off" {
  command = plan
  variables {
    application_gateway_principal_id = "bbbbbbbb-0000-0000-0000-000000000000"
    grant_application_gateway_access = false
  }

  assert {
    condition     = length(azurerm_role_assignment.application_gateway) == 0
    error_message = "grant_application_gateway_access = false still assigns the role."
  }
}

run "import_only_role" {
  command = plan
  variables {
    use_import_only_role = true
  }

  assert {
    condition     = azurerm_role_definition.importer[0].name == "Key Vault Certificate Importer (keyvault-certoperator)"
    error_message = "Another default name renames a role that is in use."
  }
  assert {
    condition = (
      length(azurerm_role_definition.importer[0].permissions) == 1 &&
      length(azurerm_role_definition.importer[0].permissions[0].actions) == 0 &&
      length(azurerm_role_definition.importer[0].permissions[0].not_actions) == 0 &&
      length(azurerm_role_definition.importer[0].permissions[0].not_data_actions) == 0 &&
      toset(azurerm_role_definition.importer[0].permissions[0].data_actions) == toset([
        "Microsoft.KeyVault/vaults/certificates/import/action",
        "Microsoft.KeyVault/vaults/certificates/read",
      ])
    )
    error_message = "The narrow role allows something else than reading and importing."
  }
  assert {
    condition = (
      azurerm_role_definition.importer[0].scope == var.key_vault_id &&
      toset(azurerm_role_definition.importer[0].assignable_scopes) == toset([var.key_vault_id])
    )
    error_message = "The narrow role can be assigned outside of this vault."
  }
}

run "import_only_role_with_its_own_name" {
  command = plan
  variables {
    use_import_only_role  = true
    import_only_role_name = "Certificate Importer (staging)"
  }

  assert {
    condition     = azurerm_role_definition.importer[0].name == "Certificate Importer (staging)"
    error_message = "import_only_role_name does not name the role."
  }
  assert {
    condition     = output.role_assigned == "Certificate Importer (staging)"
    error_message = "The role_assigned output does not say which role it is."
  }
}

run "vault_in_another_subscription" {
  command = plan
  variables {
    key_vault_id = "/subscriptions/cccccccc-0000-0000-0000-000000000000/resourceGroups/my-rg/providers/Microsoft.KeyVault/vaults/my-vault"
  }
  expect_failures = [data.azurerm_key_vault.target]
}

run "subscription_in_upper_case" {
  command = plan
  variables {
    key_vault_id = "/subscriptions/AAAAAAAA-0000-0000-0000-000000000000/resourceGroups/my-rg/providers/Microsoft.KeyVault/vaults/my-vault"
  }
}

run "vault_with_access_policies" {
  command = plan
  override_data {
    target = data.azurerm_key_vault.target
    values = {
      rbac_authorization_enabled = false
    }
  }
  expect_failures = [check.vault_uses_rbac]
}

# Applied, because the client ID is known only then.
run "chart_values" {
  assert {
    condition = yamldecode(output.helm_values_yaml) == {
      azure = {
        clientId      = output.client_id
        tenantId      = output.tenant_id
        allowedVaults = ["https://my-vault.vault.azure.net/"]
      }
      serviceAccount = {
        create = true
        name   = "keyvault-certoperator"
      }
    }
    error_message = "The chart gets other values than intended."
  }
  assert {
    condition = output.helm_values == {
      "azure.clientId"         = output.client_id
      "azure.tenantId"         = output.tenant_id
      "azure.allowedVaults[0]" = "https://my-vault.vault.azure.net/"
      "serviceAccount.create"  = "true"
      "serviceAccount.name"    = "keyvault-certoperator"
    }
    error_message = "Configurations from before 0.2.0 feed these to the set blocks of the Helm provider 2.x."
  }
  assert {
    condition     = azurerm_role_assignment.operator.principal_id == output.principal_id
    error_message = "The role goes to somebody else than the operator."
  }
  assert {
    condition     = azurerm_federated_identity_credential.operator.user_assigned_identity_id == output.identity_id
    error_message = "The operator's ServiceAccount can use another identity than the operator's."
  }
}

# Applied, because the ID of the role is known only then.
run "import_only_role_is_assigned" {
  variables {
    use_import_only_role = true
  }

  assert {
    condition     = azurerm_role_assignment.operator.role_definition_id == azurerm_role_definition.importer[0].role_definition_resource_id
    error_message = "The operator gets another role than the narrow one."
  }
}

# A value of its own for everything. Otherwise nobody notices a fixed text in the module,
# or one name in the place of another.
run "every_value_is_used" {
  command = plan
  variables {
    resource_group_name  = "identities"
    location             = "swedencentral"
    key_vault_id         = "/subscriptions/aaaaaaaa-0000-0000-0000-000000000000/resourceGroups/vaults/providers/Microsoft.KeyVault/vaults/Other-Vault"
    identity_name        = "certs"
    namespace            = "platform"
    service_account_name = "importer"
    use_import_only_role = true

    application_gateway_principal_id = "bbbbbbbb-0000-0000-0000-000000000000"
  }

  assert {
    condition = (
      data.azurerm_key_vault.target.name == "Other-Vault" &&
      data.azurerm_key_vault.target.resource_group_name == "vaults" &&
      azurerm_user_assigned_identity.operator.name == "certs" &&
      azurerm_user_assigned_identity.operator.resource_group_name == "identities" &&
      azurerm_user_assigned_identity.operator.location == "swedencentral" &&
      azurerm_federated_identity_credential.operator.name == "certs-platform" &&
      azurerm_federated_identity_credential.operator.subject == "system:serviceaccount:platform:importer" &&
      azurerm_role_definition.importer[0].scope == var.key_vault_id &&
      azurerm_role_assignment.operator.scope == var.key_vault_id &&
      azurerm_role_assignment.application_gateway[0].scope == var.key_vault_id
    )
    error_message = "The module does not use a value that it was given."
  }
}
