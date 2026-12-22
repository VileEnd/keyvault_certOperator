# terraform/README.md leaves this to the reader.

resource "azurerm_resource_group" "this" {
  name     = "my-rg"
  location = "westeurope"
}

data "azurerm_kubernetes_cluster" "this" {
  name                = "my-aks"
  resource_group_name = "my-rg"
}

data "azurerm_key_vault" "this" {
  name                = "my-vault"
  resource_group_name = "my-rg"
}
