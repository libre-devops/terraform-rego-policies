# METADATA
# title: Key Vault not in RBAC authorization mode
# description: >-
#   With access policies, whoever can write to the vault can give themselves its secrets; RBAC
#   authorization keeps the two apart. Also warns when azurerm 4 or an older API version leaves the
#   setting out, because access policies are the default there. Informational (warn): visible in the
#   report but it does not fail the build.
package libredevops.security.key_vault_rbac_disabled

import data.lib.plan
import rego.v1

warn contains msg if {
	some vault in plan.resources({"azurerm_key_vault"})
	uses_access_policies(vault)
	msg := sprintf("security (info): %s uses access policies instead of RBAC authorization; set rbac_authorization_enabled = true", [vault.address])
}

uses_access_policies(vault) if vault.after.rbac_authorization_enabled == false

# The name azurerm 4 had before.
uses_access_policies(vault) if vault.after.enable_rbac_authorization == false

# azurerm 4 falls back to access policies when neither is set, and shows the argument as unknown.
uses_access_policies(vault) if {
	plan.left_out(vault, "rbac_authorization_enabled")
	plan.left_out(vault, "enable_rbac_authorization")
	vault.change.type == "azurerm_key_vault"
}

# In the API, a vault that says nothing gets access policies up to version 2026-02-01, and RBAC from
# then on: https://learn.microsoft.com/en-us/azure/key-vault/general/access-control-default
uses_access_policies(vault) if {
	vault.change.type == "azapi_resource"
	not plan.is_unknown(vault, "rbac_authorization_enabled")
	vault.after.rbac_authorization_enabled == null
	split(vault.change.change.after.type, "@")[1] < "2026-02-01"
}
