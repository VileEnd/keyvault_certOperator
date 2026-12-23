#!/usr/bin/env bash
#
# Provisions the Azure side of keyvault-certoperator:
#   * a user-assigned managed identity for the operator
#   * a federated credential binding it to the operator's ServiceAccount
#   * the Key Vault role assignment it needs, scoped to the vault
#
# It can run again at any time: what exists stays as it is, and only what is
# missing is added. For a second cluster that shares the identity, run it again
# with that cluster's name.
#
# It also prints the role assignment Application Gateway needs, which is a
# *different* identity with a *narrower* role. Never share one identity between
# the operator and the gateway: the operator writes certificates, the gateway
# only reads the secret behind one.
#
# Requires the Azure CLI, logged in, with the right to change the cluster and to
# create an identity, a role and its assignment. Owner of the subscription has all
# of them.
set -euo pipefail

: "${SUBSCRIPTION_ID:?set SUBSCRIPTION_ID}"
: "${RESOURCE_GROUP:?set RESOURCE_GROUP}"
: "${CLUSTER_NAME:?set CLUSTER_NAME}"
: "${KEYVAULT_NAME:?set KEYVAULT_NAME}"

IDENTITY_NAME="${IDENTITY_NAME:-keyvault-certoperator}"
OPERATOR_NAMESPACE="${OPERATOR_NAMESPACE:-keyvault-certoperator-system}"
# The federated credential matches this as a literal string, so it has to be
# the name that actually exists in the cluster. The two install paths do not
# agree: the Helm chart names the ServiceAccount after the release, while the
# kustomize manifests under config/ prefix it with "-controller-manager".
#
# The default below is the Helm name, because the Helm command this script
# prints is what most people run. It is passed to that command explicitly, so
# the two cannot drift. Override it for the kustomize path:
#
#   SERVICE_ACCOUNT=keyvault-certoperator-controller-manager
SERVICE_ACCOUNT="${SERVICE_ACCOUNT:-keyvault-certoperator}"
# The operator gets a role that can only read and import certificates, see
# keyvault-import-only-role.json. USE_CUSTOM_ROLE=0 gives it the built-in "Key
# Vault Certificates Officer" instead, which can also delete and purge.
USE_CUSTOM_ROLE="${USE_CUSTOM_ROLE:-1}"
# A role's name can exist only once in a tenant. Take another one here if a
# different subscription already uses this.
CUSTOM_ROLE_NAME="${CUSTOM_ROLE_NAME:-Key Vault Certificate Importer}"
OFFICER="Key Vault Certificates Officer"

az account set --subscription "$SUBSCRIPTION_ID"

enabled=$(az aks show \
  --resource-group "$RESOURCE_GROUP" \
  --name "$CLUSTER_NAME" \
  --query "oidcIssuerProfile.enabled && securityProfile.workloadIdentity.enabled" -o tsv)
if [[ "$enabled" == true ]]; then
  echo "==> The OIDC issuer and workload identity are enabled on ${CLUSTER_NAME}"
else
  echo "==> Enabling the OIDC issuer and workload identity. The API server may restart"
  az aks update \
    --resource-group "$RESOURCE_GROUP" \
    --name "$CLUSTER_NAME" \
    --enable-oidc-issuer \
    --enable-workload-identity \
    --only-show-errors >/dev/null
fi

OIDC_ISSUER=$(az aks show \
  --resource-group "$RESOURCE_GROUP" \
  --name "$CLUSTER_NAME" \
  --query oidcIssuerProfile.issuerUrl -o tsv)

identities=$(az identity list --resource-group "$RESOURCE_GROUP" --query "[].name" -o tsv)
if grep -qixF "$IDENTITY_NAME" <<<"$identities"; then
  echo "==> The managed identity ${IDENTITY_NAME} exists"
else
  echo "==> Creating the managed identity ${IDENTITY_NAME}"
  az identity create \
    --name "$IDENTITY_NAME" \
    --resource-group "$RESOURCE_GROUP" \
    --only-show-errors >/dev/null
fi

CLIENT_ID=$(az identity show --name "$IDENTITY_NAME" --resource-group "$RESOURCE_GROUP" --query clientId -o tsv)
PRINCIPAL_ID=$(az identity show --name "$IDENTITY_NAME" --resource-group "$RESOURCE_GROUP" --query principalId -o tsv)
TENANT_ID=$(az account show --query tenantId -o tsv)

SUBJECT="system:serviceaccount:${OPERATOR_NAMESPACE}:${SERVICE_ACCOUNT}"
credentials=$(az identity federated-credential list \
  --identity-name "$IDENTITY_NAME" \
  --resource-group "$RESOURCE_GROUP" \
  --query "[].[name, issuer, subject]" -o tsv)
trusted=$(awk -F '\t' -v issuer="$OIDC_ISSUER" -v subject="$SUBJECT" \
  '$2 == issuer && $3 == subject { print $1 }' <<<"$credentials")
if [[ -n "$trusted" ]]; then
  echo "==> The identity is federated to ${OPERATOR_NAMESPACE}/${SERVICE_ACCOUNT}: ${trusted}"
else
  # Azure overwrites a credential whose name exists, and whoever used it can no
  # longer log in: another cluster, or another ServiceAccount of this one.
  credential="fic-${IDENTITY_NAME}-${CLUSTER_NAME}"
  number=1
  while grep -qi "^${credential}"$'\t' <<<"$credentials"; do
    number=$((number + 1))
    credential="fic-${IDENTITY_NAME}-${CLUSTER_NAME}-${number}"
  done
  echo "==> Federating the identity to ${OPERATOR_NAMESPACE}/${SERVICE_ACCOUNT}: ${credential}"
  # The audience is fixed across every Azure cloud; do not change it.
  az identity federated-credential create \
    --name "$credential" \
    --identity-name "$IDENTITY_NAME" \
    --resource-group "$RESOURCE_GROUP" \
    --issuer "$OIDC_ISSUER" \
    --subject "$SUBJECT" \
    --audience api://AzureADTokenExchange \
    --only-show-errors >/dev/null
fi

VAULT_ID=$(az keyvault show --name "$KEYVAULT_NAME" --query id -o tsv)

attempts=1
if [[ "$USE_CUSTOM_ROLE" == 0 ]]; then
  ROLE_NAME="$OFFICER"
else
  ROLE_NAME="$CUSTOM_ROLE_NAME"
  role=$(az role definition list --name "$ROLE_NAME" --scope "$VAULT_ID" --query "[].id" -o tsv)
  if [[ -z "$role" ]]; then
    echo "==> Creating the role '${ROLE_NAME}'"
    definition=$(cat "$(dirname "$0")/keyvault-import-only-role.json")
    definition=${definition/REPLACE-WITH-SUBSCRIPTION-ID/"$SUBSCRIPTION_ID"}
    definition=${definition/Key Vault Certificate Importer/"$ROLE_NAME"}
    if ! az role definition create --role-definition "$definition" --only-show-errors >/dev/null; then
      cat >&2 <<EOF

The role '${ROLE_NAME}' could not be created. What Azure said is above. This run
gave the operator no access to the vault. Everything before that is done, and stays.

If you may not create roles: Owner and User Access Administrator of the subscription
may. Let one of them run this once, then run this script again:

az role definition create --role-definition '${definition}'

If the name is taken: it can exist only once in a tenant, and another subscription
has it already. Run this script again with another one in CUSTOM_ROLE_NAME.
EOF
      exit 1
    fi
    attempts=20
  fi
fi

assigned=$(az role assignment list --scope "$VAULT_ID" \
  --query "[?principalId=='${PRINCIPAL_ID}'].roleDefinitionName" -o tsv)
if grep -qxF "$ROLE_NAME" <<<"$assigned"; then
  echo "==> The identity has '${ROLE_NAME}' on the vault"
else
  echo "==> Granting '${ROLE_NAME}' on the vault only, never the subscription"
  until az role assignment create \
    --assignee-object-id "$PRINCIPAL_ID" \
    --assignee-principal-type ServicePrincipal \
    --role "$ROLE_NAME" \
    --scope "$VAULT_ID" \
    --only-show-errors >/dev/null; do
    attempts=$((attempts - 1))
    if [[ "$attempts" == 0 ]]; then
      echo "The role could not be assigned. Once that is solved, run this script again." >&2
      exit 1
    fi
    echo "    It can take some minutes until a new role can be used. Trying again in 15 seconds."
    sleep 15
  done
fi

cat <<EOF

Done. Annotate the operator's ServiceAccount with:

  azure.workload.identity/client-id: ${CLIENT_ID}

Helm:

  helm upgrade --install keyvault-certoperator ./charts/keyvault-certoperator \\
    --namespace ${OPERATOR_NAMESPACE} --create-namespace \\
    --set azure.clientId=${CLIENT_ID} \\
    --set azure.tenantId=${TENANT_ID} \\
    --set 'azure.allowedVaults={${KEYVAULT_NAME}}' \\
    --set serviceAccount.name=${SERVICE_ACCOUNT}

Always set the allowed vaults, also with Flux and kustomize: docs/install.md shows
where. Without them the operator writes to any vault that lets it in.

The ServiceAccount name is pinned above on purpose. The federated credential
matches the subject

  ${SUBJECT}

as a literal string, and a mismatch fails at token exchange with AADSTS70021,
which reports no matching federated identity record and never mentions that a
name is wrong. If you install some other way, confirm with:

  kubectl get sa -n ${OPERATOR_NAMESPACE}

Still to do, for Application Gateway:

  1. Assign a *separate* user-assigned managed identity to the gateway and give
     it "Key Vault Secrets User" on ${KEYVAULT_NAME}. The gateway reads
     /secrets/, not /certificates/, so Secrets User is the minimum.
  2. Point each listener at the versionless secret identifier this operator
     reports in status.secretIdentifier. A versioned URI permanently disables
     the four-hourly automatic rotation.
  3. If the vault has a network ACL, add the gateway's subnet explicitly (with
     the Microsoft.KeyVault service endpoint) or use a private endpoint with the
     privatelink.vaultcore.azure.net zone linked. Do not rely on the trusted
     services bypass; Microsoft's own documentation disagrees with itself about
     whether Application Gateway qualifies. The AKS node subnet needs its own
     path to the vault too -- the operator pod is definitely not a trusted
     service.
EOF

if [[ "$ROLE_NAME" != "$OFFICER" ]] && grep -qxF "$OFFICER" <<<"$assigned"; then
  cat <<EOF

The identity also still has "${OFFICER}", which can delete and
purge. The operator does not need it. A new role can take ten minutes to work; wait
that long, then remove the old one:

  az role assignment delete --assignee ${PRINCIPAL_ID} \\
    --role "${OFFICER}" --scope ${VAULT_ID}
EOF
fi
