# METADATA
# title: Storage account insecure transport
# description: >-
#   Storage accounts should require HTTPS and a modern TLS floor; plaintext HTTP or TLS 1.0/1.1
#   ingestion is interceptable. Informational (warn): visible in the report but it does not fail the
#   build.
package libredevops.security.storage_account_insecure_transport

import data.lib.plan
import rego.v1

legacy_tls := {"TLS1_0", "TLS1_1"}

warn contains msg if {
	some resource in plan.resources({"azurerm_storage_account"})
	resource.after.https_traffic_only_enabled == false
	msg := sprintf("security (info): %s allows plaintext HTTP; set https_traffic_only_enabled = true", [resource.address])
}

warn contains msg if {
	some resource in plan.resources({"azurerm_storage_account"})
	is_string(resource.after.min_tls_version)
	resource.after.min_tls_version in legacy_tls
	msg := sprintf("security (info): %s accepts legacy TLS (%s); set min_tls_version = \"TLS1_2\"", [resource.address, resource.after.min_tls_version])
}
