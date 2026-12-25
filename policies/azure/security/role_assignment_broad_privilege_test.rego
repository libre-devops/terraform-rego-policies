package libredevops.security.role_assignment_broad_privilege

import rego.v1

_ra(role, scope) := {"resource_changes": [{
	"address": "azurerm_role_assignment.t",
	"mode": "managed",
	"type": "azurerm_role_assignment",
	"change": {"after": {"role_definition_name": role, "scope": scope}},
}]}

test_warns_on_subscription_owner if {
	count(warn) == 1 with input as _ra("Owner", "/subscriptions/00000000-0000-0000-0000-000000000000")
}

test_warns_on_mg_uaa if {
	count(warn) == 1 with input as _ra("User Access Administrator", "/providers/Microsoft.Management/managementGroups/mg-platform")
}

test_warns_on_guid_role_id if {
	count(warn) == 1 with input as {"resource_changes": [{
		"address": "azurerm_role_assignment.t", "mode": "managed", "type": "azurerm_role_assignment",
		"change": {"after": {"role_definition_id": "/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "scope": "/subscriptions/00000000-0000-0000-0000-000000000000"}},
	}]}
}

test_silent_on_rg_owner if {
	count(warn) == 0 with input as _ra("Owner", "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-app")
}

test_silent_on_reader_at_subscription if {
	count(warn) == 0 with input as _ra("Reader", "/subscriptions/00000000-0000-0000-0000-000000000000")
}

test_silent_when_scope_unknown if {
	count(warn) == 0 with input as {"resource_changes": [{
		"address": "azurerm_role_assignment.t", "mode": "managed", "type": "azurerm_role_assignment",
		"change": {"after": {"role_definition_name": "Owner"}},
	}]}
}

test_warns_on_the_whole_tenant if {
	count(warn) == 1 with input as _ra("Owner", "/")
}

_pim(type) := {"resource_changes": [{
	"address": sprintf("%s.t", [type]),
	"mode": "managed",
	"type": type,
	"change": {"after": {"role_definition_id": "/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "scope": "/subscriptions/00000000-0000-0000-0000-000000000000"}},
}]}

test_warns_on_a_pim_assignment if {
	count(warn) == 1 with input as _pim("azurerm_pim_eligible_role_assignment")
	count(warn) == 1 with input as _pim("azurerm_pim_active_role_assignment")
}

test_the_message_says_so_when_a_condition_limits_the_holder if {
	owner := _ra("Owner", "/subscriptions/00000000-0000-0000-0000-000000000000")
	limited := json.patch(owner, [{"op": "add", "path": "/resource_changes/0/change/after/condition", "value": "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})))"}])
	some message in warn with input as limited
	contains(message, "check that the condition is as narrow as you mean")
}

# A pipeline's log is no place for the id of a subscription.
test_the_message_names_no_subscription if {
	warn == {"security (info): azurerm_role_assignment.t grants a role that can grant access over a whole subscription; use a narrower scope, or add a condition that limits which roles it can hand out"} with input as _ra("Owner", "/subscriptions/00000000-0000-0000-0000-000000000000")
}
