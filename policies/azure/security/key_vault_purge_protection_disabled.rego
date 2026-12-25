# METADATA
# title: Key Vault purge protection disabled
# description: >-
#   Without purge protection a deleted vault or secret can be destroyed for good before the retention
#   period ends. A vault that does not mention it has none. Throwaway test vaults are fine without.
#   Informational (warn): visible in the report but it does not fail the build.
package libredevops.security.key_vault_purge_protection_disabled

import data.lib.plan
import rego.v1

# An argument that is left out reads as null, and Azure then leaves purge protection off.
warn contains msg if {
	some vault in plan.resources({"azurerm_key_vault"})
	not plan.is_unknown(vault, "purge_protection_enabled")
	not vault.after.purge_protection_enabled == true
	msg := sprintf("security (info): %s has no purge protection; set purge_protection_enabled = true for vaults holding real material", [vault.address])
}
