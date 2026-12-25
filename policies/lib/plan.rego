# METADATA
# title: Reading a Terraform plan
# description: >-
#   What a plan says about a resource, what it leaves open until the apply, and what the
#   configuration did not set. Resources made with azapi_resource are handed over under the names
#   azurerm uses, so a rule is written once.
package lib.plan

import data.lib.azapi
import rego.v1

# resources(types) are the managed resources of these azurerm types that exist after the apply,
# as {address, type, after, unknown, change}.
resources(types) := [resource |
	some resource in all_resources
	resource.type in types
]

all_resources contains resource if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type != "azapi_resource"
	is_object(rc.change.after)
	resource := {
		"address": rc.address,
		"type": rc.type,
		"after": rc.change.after,
		"unknown": object.get(rc.change, "after_unknown", {}),
		"change": rc,
	}
}

all_resources contains resource if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type == "azapi_resource"
	is_object(rc.change.after)
	translated := azapi.translate(rc)
	resource := object.union(translated, {"address": rc.address, "change": rc})
}

# is_unknown(resource, key) is true when the plan leaves the argument, or a part of it, open until
# the apply. Look at it before you call something missing.
is_unknown(resource, key) if {
	walk(resource.unknown[key], [_, value])
	value == true
}

# left_out(resource, key) is true when the configuration does not mention the argument, so the
# provider decides. azurerm 4 shows such an argument as unknown, the same as one that waits for
# another resource; only the configuration tells the two apart.
left_out(resource, key) if {
	declared := configuration[declaration(resource.change)]
	not key in object.keys(object.get(declared, "expressions", {}))
}

# is_new(resource) is true for a resource this plan creates, a replacement included.
is_new(resource) if "create" in resource.change.change.actions

# declaration(rc) is the address without the keys of count and for_each.
declaration(rc) := concat(".", array.concat(module, [rc.type, rc.name])) if {
	module := [plain |
		address := object.get(rc, "module_address", "")
		address != ""
		plain := regex.replace(address, `\[("[^"]*"|[0-9]+)\]`, "")
	]
}

# configuration holds what every resource declares, by the address of its declaration. It is put
# together once: a rule with the address in its head would read the whole configuration again for
# each resource. object.union_n never stops on two entries with one address.
configuration := object.union_n([{address: resource} |
	walk(input.configuration.root_module, [path, resource])
	path[count(path) - 2] == "resources"

	# An argument can hold something called resources as well, such as a template.
	not "expressions" in path
	modules := [sprintf("module.%s", [path[i + 1]]) | some i, "module_calls" in path]
	address := concat(".", array.concat(modules, [resource.address]))
])
