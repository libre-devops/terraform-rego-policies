# METADATA
# title: Sentinel analytics rule hygiene
# description: >-
#   A scheduled or NRT analytics rule that creates incidents declares MITRE tactics and techniques and
#   maps entities, so that an analyst can triage what it finds. Rules that are off or create no
#   incident are left alone. Informational (warn): visible in the report but it does not fail the
#   build.
package libredevops.sentinel.scheduled_rule_hygiene

import data.lib.plan
import rego.v1

rule_types := {"azurerm_sentinel_alert_rule_scheduled", "azurerm_sentinel_alert_rule_nrt"}

reasons := {
	"tactics": "MITRE tactics",
	"techniques": "MITRE techniques",
	"entity_mapping": "mapped entities",
}

# One warning for each rule, with everything it lacks.
warn contains msg if {
	some rule in plan.resources(rule_types)
	raises_incidents(rule)
	lacks := [words |
		some key in ["tactics", "techniques", "entity_mapping"]
		not plan.is_unknown(rule, key)
		count([x | some x in rule.after[key]]) == 0
		words := reasons[key]
	]
	count(lacks) > 0
	msg := sprintf("sentinel (info): %s has no %s; an analyst needs them to triage its incidents", [rule.address, concat(", no ", lacks)])
}

# A rule that is off, or that creates no incident, gives an analyst nothing to triage.
raises_incidents(rule) if {
	not rule.after.enabled == false
	not no_incident(rule)
}

no_incident(rule) if {
	some incident in rule.after.incident
	incident.create_incident_enabled == false
}
