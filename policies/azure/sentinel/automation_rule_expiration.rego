# METADATA
# title: Sentinel automation rule that closes incidents expires
# description: >-
#   An automation rule that closes incidents hides something, for a maintenance window or a noisy
#   detection. Without an expiration it goes on after its reason has passed. Rules that assign an
#   incident or run a playbook are meant to stay and are left alone. Informational (warn): visible in
#   the report but it does not fail the build.
package libredevops.sentinel.automation_rule_expiration

import data.lib.plan
import rego.v1

# Only a rule that closes incidents by itself hides something when it outlives its reason. One that
# assigns an incident or runs a playbook is meant to stay.
warn contains msg if {
	some rule in plan.resources({"azurerm_sentinel_automation_rule"})
	some action in rule.after.action_incident
	action.status == "Closed"
	not rule.after.enabled == false
	not plan.is_unknown(rule, "expiration")
	object.get(rule.after, "expiration", null) in {null, ""}
	msg := sprintf("sentinel (info): %s closes incidents and never ends; set expiration", [rule.address])
}
