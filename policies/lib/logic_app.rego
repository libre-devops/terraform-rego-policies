# METADATA
# title: Reading Logic App definitions
# description: >-
#   Triggers and actions of Consumption workflows, whether each is a resource of its own
#   (azurerm_logic_app_action_custom), or all of them stand in one definition (azapi_resource).
package lib.logic_app

import data.lib.plan
import rego.v1

apps := plan.resources({"azurerm_logic_app_workflow", "azurerm_logic_app_standard"})

# parts are the triggers and actions of every workflow, as {address, name, body}, nested ones
# included: a branch, a loop and a scope hold actions of their own.
parts contains part if {
	some resource in plan.resources({"azurerm_logic_app_action_custom", "azurerm_logic_app_trigger_custom"})
	body := json.unmarshal(resource.after.body)
	some part in [{"address": resource.address, "name": resource.after.name, "body": body}]
}

parts contains part if {
	some resource in plan.resources({"azurerm_logic_app_action_custom"})
	body := json.unmarshal(resource.after.body)
	some part in nested(resource.address, body)
}

parts contains part if {
	some resource in plan.resources({"azurerm_logic_app_workflow"})
	some part in nested(resource.address, resource.after.definition)
}

# nested(address, body) finds actions only where a definition keeps them, under actions or triggers.
# Data that happens to have a type of "http" is not an action.
nested(address, body) := {{"address": address, "name": path[count(path) - 1], "body": value} |
	walk(body, [path, value])
	path[count(path) - 2] in {"actions", "triggers"}
	is_string(value.type)
	is_container(path)
}

# inputs and parameters hold data, not actions.
is_container(path) if {
	every step in path {
		not step in {"inputs", "parameters", "outputs", "runtimeConfiguration"}
	}
}
