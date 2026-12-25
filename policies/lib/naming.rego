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

rule_ids(rc) := standard.arm_types[arm_type(rc)] if {
	rc.type == "azapi_resource"
	arm_type(rc) != "microsoft.web/sites"
}

# One ARM type makes web apps, function apps and logic apps. Its kind tells them apart.
rule_ids(rc) := standard.azurerm_types[site(lower(object.get(rc.change.after, ["body", "kind"], "")))] if {
	rc.type == "azapi_resource"
	arm_type(rc) == "microsoft.web/sites"
}

site(kind) := "azurerm_logic_app_standard" if {
	contains(kind, "workflowapp")
} else := "azurerm_linux_function_app" if {
	contains(kind, "functionapp")
} else := "azurerm_linux_web_app"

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

# Azure looks for these resources by a name it chose itself, so the convention has no say in them.
prescribed := {
	"azurerm_private_dns_zone": `(^|\.)privatelink[.-]|\.appserviceenvironment\.(net|us)$`,
	"azurerm_subnet": `^(AzureBastionSubnet|AzureFirewallSubnet|AzureFirewallManagementSubnet|GatewaySubnet|RouteServerSubnet)$`,
	"azurerm_network_watcher": `^NetworkWatcher_[a-z0-9]+$`,
	"azurerm_resource_group": `^NetworkWatcherRG$`,
}

arm_prescribed := {
	"microsoft.network/privatednszones": "azurerm_private_dns_zone",
	"microsoft.network/virtualnetworks/subnets": "azurerm_subnet",
	"microsoft.network/networkwatchers": "azurerm_network_watcher",
	"microsoft.resources/resourcegroups": "azurerm_resource_group",
}

is_prescribed(rc, name) if regex.match(prescribed[rc.type], name)

is_prescribed(rc, name) if {
	rc.type == "azapi_resource"
	regex.match(prescribed[arm_prescribed[arm_type(rc)]], name)
}

# offenders(changes) returns {address, name, ids} for resources this plan creates whose name is known
# and does not follow the convention. A resource that already exists cannot take another name without
# being replaced, so it is left alone.
offenders(changes) := {obj |
	some rc in changes
	rc.mode == "managed"
	"create" in rc.change.actions
	ids := rule_ids(rc)
	name := rc.change.after[attribute(rc.type)]
	is_string(name)
	not is_prescribed(rc, name)
	not fits_any(name, ids)
	obj := {"address": rc.address, "name": name, "ids": ids}
}

stages := `(?:poc|mvp|dev|tst|stg|uat|ppd|prd)`

# reason(name, rule) is what is wrong with a name, in a few words.
reason(name, rule) := sprintf("is %d characters long; Azure allows %d to %d", [count(name), rule.min_length, rule.max_length]) if {
	regex.match(rule.pattern, name)
} else := sprintf("does not start with %s", [start(rule)]) if {
	not startswith(name, start(rule))
} else := no_stage if {
	contains(rule.construct, "${suffix}")
	not regex.match(stages, name)
} else := "does not follow the convention"

# start(rule) is what every name of the kind begins with.
start(rule) := split(rule.construct, "${")[0]

no_stage := "names no stage (poc, mvp, dev, tst, stg, uat, ppd or prd)"

# groups(offenders) puts together the names that are wrong in the same way: {words: names}.
groups(offenders) := {words: names |
	some offender in offenders
	words := complaint(offender)
	names := sort([shown(other) | some other in offenders; complaint(other) == words])
}

complaint(offender) := no_stage if {
	reason(offender.name, closest(offender)) == no_stage
} else := sprintf("%s name %s, such as %s", [rule.asset, reason(offender.name, rule), rule.example]) if {
	rule := closest(offender)
}

# closest(offender) is the rule whose beginning the name has, or else the first of its rules.
closest(offender) := array.concat(
	[standard.resources[i] | some i in offender.ids; startswith(offender.name, start(standard.resources[i]))],
	[standard.resources[offender.ids[0]]],
)[0]

# shown(offender) is the address, with the name when the address does not have it in it.
shown(offender) := offender.address if contains(offender.address, offender.name)

shown(offender) := sprintf("%s (%s)", [offender.address, offender.name]) if not contains(offender.address, offender.name)
