# 3.0 turned the blocks for a release's settings into a list. Both have to work.
terraform {
  required_providers {
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.17"
    }
  }
}
