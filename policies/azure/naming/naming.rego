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

# One warning for each way of being wrong, with every resource it is true of.
warn contains msg if {
	some words, names in naming.groups(naming.offenders(input.resource_changes))
	msg := sprintf("naming (info): %s: %s", [words, concat(", ", names)])
}
