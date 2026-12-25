# METADATA
# title: Libre DevOps Azure naming convention
# description: >-
#   Warns on a resource whose name does not follow the Libre DevOps Azure naming convention
#   (https://libredevops.org/docs/documents/azure-naming-convention): every azurerm type the
#   convention lists, and an azapi_resource by the ARM type it creates. The rules are generated from
#   the convention's published JSON into lib.naming_standard.
package libredevops.naming

import data.lib.naming
import rego.v1

# What is wrong with names, and every resource it is true of.
complaints[words] contains name if {
	some offender in naming.offenders(input.resource_changes)
	words := naming.complaint(offender)
	name := naming.shown(offender)
}

warn contains msg if {
	some words, names in complaints
	msg := sprintf("naming (info): %s: %s", [words, concat(", ", sort(names))])
}
