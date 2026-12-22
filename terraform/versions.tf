terraform {
  required_version = ">= 1.5"

  required_providers {
    azurerm = {
      source = "hashicorp/azurerm"
      # 4.65 is the first version that knows user_assigned_identity_id on the
      # federated credential, and 5.0 knows nothing else. There is no upper limit,
      # because your own configuration has to be able to choose.
      version = ">= 4.65.0"
    }
  }
}
