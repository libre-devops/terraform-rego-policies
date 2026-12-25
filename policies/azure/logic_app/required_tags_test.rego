package libredevops.logicapp.required_tags

import rego.v1

_app(type, tags, unknown) := {"resource_changes": [{
	"address": sprintf("%s.t", [type]),
	"mode": "managed",
	"type": type,
	"change": {"after": {"name": "logic-ldo-uks-prd-001", "tags": tags}, "after_unknown": unknown},
}]}

_workflow(tags) := _app("azurerm_logic_app_workflow", tags, {})

_full := {
	"hidden-title": "HTTP - does a thing",
	"environment": "prd",
	"managed-by": "terraform",
	"owner": "platform",
	"cost-centre": "671888",
}

test_silent_when_all_present if {
	count(warn) == 0 with input as _workflow(_full)
}

test_one_warning_names_every_missing_tag if {
	warn == {"logic app standard (info): azurerm_logic_app_workflow.t lacks the tags managed-by, owner"} with input as _workflow(object.remove(_full, {"managed-by", "owner"}))
}

# The provider plans null for an app without tags, not an empty map.
test_warns_when_there_are_no_tags if {
	count(warn) == 1 with input as _workflow(null)
	count(warn) == 1 with input as _app("azurerm_logic_app_standard", null, {})
}

test_warns_on_a_blank_value if {
	count(warn) == 1 with input as _workflow(object.union(_full, {"environment": "  "}))
}

test_names_are_compared_without_case_and_hyphens if {
	count(warn) == 0 with input as _workflow({"hidden-title": "x", "Environment": "prd", "managedBy": "terraform", "Owner": "platform", "costCentre": "671888"})
}

test_silent_when_the_tags_are_known_after_the_apply if {
	count(warn) == 0 with input as _app("azurerm_logic_app_workflow", null, {"tags": true})
	count(warn) == 0 with input as _app("azurerm_logic_app_workflow", object.remove(_full, {"owner"}), {"tags": {"owner": true}})
}
