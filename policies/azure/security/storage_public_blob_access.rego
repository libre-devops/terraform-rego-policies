# METADATA
# title: Storage public blob access
# description: >-
#   Anonymous blob access is the classic data-leak primitive: the account must not allow public
#   nested items, and containers should stay private. Informational (warn): visible in the report but
#   it does not fail the build.
package libredevops.security.storage_public_blob_access

import data.lib.plan
import rego.v1

warn contains msg if {
	some resource in plan.resources({"azurerm_storage_account"})
	resource.after.allow_nested_items_to_be_public == true
	msg := sprintf("security (info): %s permits public blob containers; set allow_nested_items_to_be_public = false", [resource.address])
}

warn contains msg if {
	some resource in plan.resources({"azurerm_storage_container"})
	is_string(resource.after.container_access_type)
	resource.after.container_access_type != "private"
	msg := sprintf("security (info): %s grants anonymous %q access; container_access_type should be private", [resource.address, resource.after.container_access_type])
}
