package libredevops.logicapp.managed_identity

import rego.v1

_workflow(after, unknown) := {"resource_changes": [{
	"address": "azurerm_logic_app_workflow.t",
	"mode": "managed",
	"type": "azurerm_logic_app_workflow",
	"change": {"after": object.union({"name": "logic-ldo-uks-prd-001"}, after), "after_unknown": unknown},
}]}

_azapi(type, body, after) := {"resource_changes": [{
	"address": "azapi_resource.t",
	"mode": "managed",
	"type": "azapi_resource",
	"change": {"after": object.union({"type": type, "body": body}, after)},
}]}

test_silent_on_user_assigned if {
	count(warn) == 0 with input as _workflow({"identity": [{"type": "UserAssigned", "identity_ids": ["/subscriptions/x/id"]}]}, {})
}

test_silent_on_system_assigned if {
	count(warn) == 0 with input as _workflow({"identity": [{"type": "SystemAssigned"}]}, {})
}

test_warns_on_empty_identity if {
	count(warn) == 1 with input as _workflow({"identity": []}, {})
}

test_warns_on_unrecognised_type if {
	count(warn) == 1 with input as _workflow({"identity": [{"type": "None"}]}, {})
}

test_silent_when_the_identity_is_known_after_the_apply if {
	count(warn) == 0 with input as _workflow({}, {"identity": true})
	count(warn) == 0 with input as _workflow({"identity": [{}]}, {"identity": [{"type": true}]})
}

test_reads_azapi if {
	count(warn) == 1 with input as _azapi("Microsoft.Logic/workflows@2019-05-01", {"properties": {}}, {"identity": []})
	count(warn) == 1 with input as _azapi("Microsoft.Web/sites@2024-04-01", {"kind": "functionapp,workflowapp"}, {})
	count(warn) == 0 with input as _azapi("Microsoft.Web/sites@2024-04-01", {"kind": "functionapp,workflowapp"}, {"identity": [{"type": "SystemAssigned"}]})
	count(warn) == 0 with input as _azapi("Microsoft.Web/sites@2024-04-01", {"kind": "functionapp"}, {})
}
