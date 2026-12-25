package libredevops.sentinel.scheduled_rule_hygiene

import rego.v1

_rule(type, after, unknown) := {"resource_changes": [{
	"address": sprintf("%s.this", [type]),
	"mode": "managed",
	"type": type,
	"change": {"after": after, "after_unknown": unknown},
}]}

_scheduled(after) := _rule("azurerm_sentinel_alert_rule_scheduled", after, {})

_complete := {
	"enabled": true,
	"tactics": ["CredentialAccess"],
	"techniques": ["T1110"],
	"entity_mapping": [{"entity_type": "Account"}],
}

test_silent_on_complete_rule if {
	count(warn) == 0 with input as _scheduled(_complete)
}

test_one_warning_names_everything_that_is_missing if {
	warn == {"sentinel (info): azurerm_sentinel_alert_rule_scheduled.this has no MITRE tactics, no MITRE techniques, no mapped entities; an analyst needs them to triage its incidents"} with input as _scheduled({"tactics": null, "techniques": [], "entity_mapping": []})
}

test_warns_on_missing_entity_mapping_only if {
	some message in warn with input as _scheduled(object.union(_complete, {"entity_mapping": []}))
	contains(message, "has no mapped entities;")
}

test_covers_nrt_rules if {
	count(warn) == 1 with input as _rule("azurerm_sentinel_alert_rule_nrt", {}, {})
}

test_silent_on_what_is_known_after_the_apply if {
	count(warn) == 0 with input as _rule("azurerm_sentinel_alert_rule_scheduled", {}, {"tactics": true, "techniques": true, "entity_mapping": [{"entity_type": true}]})
}

test_silent_on_a_rule_that_raises_no_incident if {
	count(warn) == 0 with input as _scheduled({"enabled": false})
	count(warn) == 0 with input as _scheduled({"incident": [{"create_incident_enabled": false}]})
}

test_ignores_other_rule_kinds if {
	# Fusion, ML behaviour analytics, TI rules are template-driven and carry no tactics field.
	count(warn) == 0 with input as _rule("azurerm_sentinel_alert_rule_fusion", {"name": "fusion"}, {})
}

test_reads_azapi if {
	rule := {"resource_changes": [{
		"address": "azapi_resource.t",
		"mode": "managed",
		"type": "azapi_resource",
		"change": {"after": {"type": "Microsoft.SecurityInsights/alertRules@2025-09-01", "body": {"kind": "Scheduled", "properties": {"enabled": true, "tactics": ["Impact"]}}}},
	}]}
	some message in warn with input as rule
	contains(message, "has no MITRE techniques, no mapped entities;")
}
