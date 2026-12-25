# METADATA
# title: Privileged roles at a wide scope
# description: >-
#   Owner, User Access Administrator and Role Based Access Control Administrator can grant access to
#   anybody. Given over a subscription, a management group or the whole tenant, use a narrower scope,
#   or a condition that limits which roles the holder can hand out. Reads PIM assignments as well.
#   Informational (warn): visible in the report but it does not fail the build.
package libredevops.security.role_assignment_broad_privilege

import data.lib.plan
import rego.v1

# PIM makes a role eligible or active for a time, with arguments of the same names.
assignment_types := {
	"azurerm_role_assignment",
	"azurerm_pim_eligible_role_assignment",
	"azurerm_pim_active_role_assignment",
}

privileged_names := {"owner", "user access administrator", "role based access control administrator"}

privileged_guids := {
	"8e3af657-a8ff-443c-a75c-2fe8c4bcb635", # Owner
	"18d7d88d-d35e-4fb5-a5c3-7773c20a72d9", # User Access Administrator
	"f58310d9-a9f6-439a-9e8d-f62e7b41a168", # Role Based Access Control Administrator
}

is_privileged(after) if lower(after.role_definition_name) in privileged_names

is_privileged(after) if {
	some guid in privileged_guids
	endswith(lower(after.role_definition_id), guid)
}

# "/" is the whole tenant.
wide_scope(scope) if trim_right(scope, "/") == ""

wide_scope(scope) if regex.match(`^/subscriptions/[^/]+/?$`, lower(scope))

wide_scope(scope) if startswith(lower(scope), "/providers/microsoft.management/managementgroups/")

warn contains msg if {
	some assignment in plan.resources(assignment_types)
	is_privileged(assignment.after)
	wide_scope(assignment.after.scope)
	msg := sprintf("security (info): %s grants a role that can grant access over %s%s", [assignment.address, reach(assignment.after.scope), advice(assignment)])
}

# In words, because a pipeline's log is no place for the id of a subscription.
reach(scope) := "the whole tenant" if {
	trim_right(scope, "/") == ""
} else := "a whole subscription" if {
	startswith(lower(scope), "/subscriptions/")
} else := "a management group"

advice(assignment) := "; its condition limits which roles it can hand out, so check that the condition is as narrow as you mean" if {
	limited(assignment)
} else := "; use a narrower scope, or add a condition that limits which roles it can hand out"

limited(assignment) if contains(lower(assignment.after.condition), "microsoft.authorization/roleassignments")
