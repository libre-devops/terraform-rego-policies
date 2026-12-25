package libredevops.sentinel.automation_rule_expiration

import rego.v1

_rule(after, unknown) := {"resource_changes": [{
	"address": "azurerm_sentinel_automation_rule.suppress_maintenance",
	"mode": "managed",
	"type": "azurerm_sentinel_automation_rule",
	"change": {"after": after, "after_unknown": unknown},
}]}

_closes := {"display_name": "Suppress during maintenance", "enabled": true, "action_incident": [{"status": "Closed"}]}

test_warns_when_a_rule_that_closes_never_ends if {
	count(warn) == 1 with input as _rule(_closes, {})
	count(warn) == 1 with input as _rule(object.union(_closes, {"expiration": null}), {})
}

test_silent_when_expiration_set if {
	count(warn) == 0 with input as _rule(object.union(_closes, {"expiration": "2026-12-31T23:59:00Z"}), {})
}

test_silent_when_expiration_is_known_after_the_apply if {
	count(warn) == 0 with input as _rule(_closes, {"expiration": true})
}

# Rules that assign an incident or run a playbook are meant to stay.
test_silent_on_a_rule_that_closes_nothing if {
	count(warn) == 0 with input as _rule({"enabled": true, "action_incident": [{"status": null, "owner_id": "x"}]}, {})
	count(warn) == 0 with input as _rule({"enabled": true, "action_playbook": [{"order": 1}]}, {})
}

test_silent_on_a_rule_that_is_off if {
	count(warn) == 0 with input as _rule(object.union(_closes, {"enabled": false}), {})
}

test_reads_azapi if {
	body := {"properties": {
		"triggeringLogic": {"isEnabled": true},
		"actions": [{"actionType": "ModifyProperties", "actionConfiguration": {"status": "Closed"}}],
	}}
	count(warn) == 1 with input as {"resource_changes": [{
		"address": "azapi_resource.t",
		"mode": "managed",
		"type": "azapi_resource",
		"change": {"after": {"type": "Microsoft.SecurityInsights/automationRules@2025-09-01", "body": body}},
	}]}
}

test_silent_on_other_types if {
	count(warn) == 0 with input as {"resource_changes": [{
		"address": "azurerm_sentinel_alert_rule_scheduled.this",
		"mode": "managed",
		"type": "azurerm_sentinel_alert_rule_scheduled",
		"change": {"after": {"name": "x"}},
	}]}
}
