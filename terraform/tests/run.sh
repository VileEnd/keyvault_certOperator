#!/usr/bin/env bash
#
# Checks the module, the example, and what the guides show: once with the oldest
# providers that have to work, and once with the newest. Nothing is created, there
# is no Azure here. "make tf-validate" runs this.
set -euo pipefail
cd "$(dirname "$0")/.."

TERRAFORM="${TERRAFORM:-terraform}"

# Every provider is downloaded only once. Without a lock file, and there is none,
# Terraform wants to be told that this is fine.
export TF_PLUGIN_CACHE_DIR="${TF_PLUGIN_CACHE_DIR:-$HOME/.terraform.d/plugin-cache}"
export TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE=1
mkdir -p "$TF_PLUGIN_CACHE_DIR"

# Everything runs in copies, because they need different providers.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# check <directory> <test or validate>
check() {
  echo "==> $1"
  "$TERRAFORM" -chdir="$work/$1" init -backend=false -input=false -upgrade > /dev/null
  "$TERRAFORM" -chdir="$work/$1" version | grep provider
  "$TERRAFORM" -chdir="$work/$1" "$2"
}

# guide <name> <file> puts together what a guide shows about this module and what
# it leaves to the reader. The module is the one from here, not the released one.
guide() {
  mkdir "$work/$providers/$1"
  cp "tests/docs/$1"/* tests/docs/guide.tftest.hcl "$work/$providers/$1"
  if [[ "$providers" == oldest ]]; then
    cp tests/docs/oldest-helm.tf "$work/$providers/$1"
  fi
  awk '
    /^```hcl$/ { block = ""; inside = 1; next }
    /^```$/ { if (inside && block ~ /certoperator/) print block; inside = 0 }
    inside { block = block $0 "\n" }
  ' "$2" | sed -E 's|"github.com/.*//terraform[?]ref=.*"|"../module"|' > "$work/$providers/$1/main.tf"
  check "$providers/$1" test
}

for providers in oldest newest; do
  mkdir -p "$work/$providers/module"
  cp -R ./*.tf tests examples "$work/$providers/module"
  if [[ "$providers" == oldest ]]; then
    # "At least 4.65.0" becomes "exactly 4.65.0", also for everything that uses it.
    sed -E 's/^( +version = ")>= /\1/' versions.tf > "$work/$providers/module/versions.tf"
  fi

  check "$providers/module" test
  check "$providers/module/examples/aks" validate
  guide azure-setup ../docs/azure-setup.md
  guide readme README.md
done
