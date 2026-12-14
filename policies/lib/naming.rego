# METADATA
# title: Libre DevOps naming convention helpers
# description: >-
#   Checks names against the Libre DevOps Azure naming convention
#   (https://libredevops.org/docs/documents/azure-naming-convention). The convention's rules come
#   from lib.naming_standard, which is generated from the convention's published JSON, so nothing
#   here restates them.
package lib.naming

import data.lib.naming_standard as standard
import rego.v1

# attribute(tf_type) is the argument that holds a type's name: name, unless the convention says
# otherwise (an API Management product is named by product_id, for example).
attribute(tf_type) := object.get(standard.name_attributes, tf_type, "name")

# arm_type(rc) is the ARM type an azapi_resource creates, lower case and without its API version.
arm_type(rc) := lower(split(rc.change.after.type, "@")[0])

# rule_ids(rc) are the convention's rules for a resource change, as indexes into
# standard.resources: by its azurerm type, or for an azapi_resource by the ARM type it creates. A
# type the convention has no entry for has none, so is not checked.
rule_ids(rc) := standard.azurerm_types[rc.type]

rule_ids(rc) := standard.arm_types[arm_type(rc)] if rc.type == "azapi_resource"

# fits(name, rule) is true when a name matches a rule's pattern and length.
fits(name, rule) if {
	count(name) >= rule.min_length
	count(name) <= rule.max_length
	regex.match(rule.pattern, name)
}

# fits_any(name, ids) is true when a name fits any of the rules: one azurerm type can create
# several of the convention's resources (a Cosmos DB account of any API, for example).
fits_any(name, ids) if {
	some i in ids
	fits(name, standard.resources[i])
}

# offenders(changes) returns {address, name, ids} objects for managed resources whose name is known
# at plan time and does not follow the convention. A name unknown (computed) at plan time is
# skipped: there is nothing to check yet.
offenders(changes) := {obj |
	some rc in changes
	rc.mode == "managed"
	ids := rule_ids(rc)
	name := rc.change.after[attribute(rc.type)]
	is_string(name)
	not fits_any(name, ids)
	obj := {"address": rc.address, "name": name, "ids": ids}
}

# describe(rule) is a rule in words, for warning messages.
describe(rule) := sprintf(
	"%s: %s, %d-%d characters, for example %s",
	[rule.asset, rule.construct, rule.min_length, rule.max_length, rule.example],
)

# message(offender) is the standard informational warning text.
message(offender) := sprintf(
	"naming (info): %s name %q does not follow the convention for %s",
	[offender.address, offender.name, concat("; or ", [describe(standard.resources[i]) | some i in offender.ids])],
)
