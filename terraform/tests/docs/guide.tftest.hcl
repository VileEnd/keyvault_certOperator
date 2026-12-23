# Applies what a guide shows, as somebody who starts with it. Nothing exists before,
# so the plan also has to work without knowing any ID that Azure hands out.

mock_provider "azurerm" {
  source = "../module/tests/azure"
}

mock_provider "helm" {}

run "from_scratch" {
  assert {
    condition     = yamldecode(helm_release.certoperator.values[0]).azure.allowedVaults == ["https://my-vault.vault.azure.net/"]
    error_message = "The guide installs the operator without the list of allowed vaults."
  }
}
