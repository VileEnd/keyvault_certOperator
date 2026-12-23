# docs/azure-setup.md leaves this to the reader.
resource "azurerm_user_assigned_identity" "appgw" {
  name                = "my-appgw"
  resource_group_name = "my-rg"
  location            = "westeurope"
}
