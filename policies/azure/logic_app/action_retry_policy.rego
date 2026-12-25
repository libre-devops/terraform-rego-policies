# METADATA
# title: Logic App external calls say how to retry
# description: >-
#   Every call out of a workflow (Http, ApiConnection and their webhooks, triggers included, at any
#   depth) sets a retryPolicy: an exponential retry, or type none for a call that must not repeat,
#   never the silent default, per the Libre DevOps Logic App standard. Informational (warn): visible
#   in the report but it does not fail the build.
package libredevops.logicapp.action_retry_policy

import data.lib.logic_app
import data.lib.plan
import rego.v1

# Where a call keeps its retryPolicy. A webhook keeps it with the subscription; an ApiConnectionWebhook
# trigger is the exception and keeps it in its inputs.
places := {
	"http": [["inputs"]],
	"apiconnection": [["inputs"]],
	"httpwebhook": [["inputs", "subscribe"]],
	"apiconnectionwebhook": [["inputs", "subscribe"], ["inputs"]],
}

says_how(part) if {
	some place in places[lower(part.body.type)]
	is_string(object.get(part.body, array.concat(place, ["retryPolicy", "type"]), null))
}

warn contains msg if {
	some part in logic_app.parts
	kept_in := places[lower(part.body.type)]
	not says_how(part)
	where := concat(" or ", [concat(".", place) | some place in kept_in])
	msg := sprintf("logic app standard (info): %s: %q calls out (%s) without a retryPolicy; set one in its %s, or type none when a second call would do harm", [part.address, part.name, part.body.type, where])
}

warn contains msg if {
	some action in plan.resources({"azurerm_logic_app_action_http"})
	msg := sprintf("logic app standard (info): %s cannot carry a retryPolicy; write the action as azurerm_logic_app_action_custom", [action.address])
}
