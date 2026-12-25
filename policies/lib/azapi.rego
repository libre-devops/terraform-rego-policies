# METADATA
# title: azapi resources under the names of azurerm
# description: >-
#   translate(rc) turns an azapi_resource into {type, after, unknown} as azurerm would show it, for
#   the Azure types the rules look at. The names on the right are those of azurerm 5.
package lib.azapi

import rego.v1

translate(rc) := object.union(
	{"unknown": {}},
	translation(arm_type(rc), rc.change.after, object.get(rc.change.after, "body", {}), object.get(rc.change, "after_unknown", {})),
)

arm_type(rc) := lower(split(rc.change.after.type, "@")[0])

# get(value, path) is null when the path does not exist, so a missing argument reads as azurerm shows it.
get(value, path) := object.get(value, path, null)

waits(unknown, path) if {
	walk(object.get(unknown, array.concat(["body"], path), false), [_, value])
	value == true
}

waits(unknown, _) if unknown.body == true

default waits(_, _) := false

opposite(true) := false

opposite(false) := true

default opposite(_) := null

translation("microsoft.storage/storageaccounts", _, body, _) := {
	"type": "azurerm_storage_account",
	"after": {
		"https_traffic_only_enabled": get(body, ["properties", "supportsHttpsTrafficOnly"]),
		"min_tls_version": get(body, ["properties", "minimumTlsVersion"]),
		"allow_nested_items_to_be_public": get(body, ["properties", "allowBlobPublicAccess"]),
	},
}

translation("microsoft.storage/storageaccounts/blobservices/containers", _, body, unknown) := {
	"type": "azurerm_storage_container",
	"after": {"container_access_type": container_access(get(body, ["properties", "publicAccess"]))},
	"unknown": {"container_access_type": waits(unknown, ["properties", "publicAccess"])},
}

translation("microsoft.keyvault/vaults", _, body, unknown) := {
	"type": "azurerm_key_vault",
	"after": {
		"rbac_authorization_enabled": get(body, ["properties", "enableRbacAuthorization"]),
		"purge_protection_enabled": get(body, ["properties", "enablePurgeProtection"]),
	},
	"unknown": {
		"rbac_authorization_enabled": waits(unknown, ["properties", "enableRbacAuthorization"]),
		"purge_protection_enabled": waits(unknown, ["properties", "enablePurgeProtection"]),
	},
}

translation("microsoft.insights/components", _, body, unknown) := {
	"type": "azurerm_application_insights",
	"after": {"local_authentication_enabled": local_authentication(body)},
	"unknown": {"local_authentication_enabled": waits(unknown, ["properties"])},
}

translation("microsoft.authorization/roleassignments", after, body, unknown) := {
	"type": "azurerm_role_assignment",
	"after": {
		"scope": get(after, ["parent_id"]),
		"role_definition_id": get(body, ["properties", "roleDefinitionId"]),
		"condition": get(body, ["properties", "condition"]),
	},
	"unknown": {"condition": waits(unknown, ["properties", "condition"])},
}

translation("microsoft.network/networksecuritygroups/securityrules", after, body, _) := {
	"type": "azurerm_network_security_rule",
	"after": object.union({"name": get(after, ["name"])}, snake(object.get(body, "properties", {}))),
}

translation("microsoft.network/networksecuritygroups", _, body, _) := {
	"type": "azurerm_network_security_group",
	"after": {"security_rule": [object.union({"name": get(rule, ["name"])}, snake(object.get(rule, "properties", {}))) |
		some rule in get(body, ["properties", "securityRules"])
	]},
}

translation("microsoft.logic/workflows", after, body, unknown) := {
	"type": "azurerm_logic_app_workflow",
	"after": object.union(app(after, body), {"definition": get(body, ["properties", "definition"])}),
	"unknown": app_unknown(unknown),
}

translation("microsoft.web/sites", after, body, unknown) := {
	"type": "azurerm_logic_app_standard",
	"after": app(after, body),
	"unknown": app_unknown(unknown),
} if {
	contains(lower(body.kind), "workflowapp")
}

translation("microsoft.securityinsights/automationrules", _, body, unknown) := {
	"type": "azurerm_sentinel_automation_rule",
	"after": {
		"enabled": get(body, ["properties", "triggeringLogic", "isEnabled"]),
		"expiration": get(body, ["properties", "triggeringLogic", "expirationTimeUtc"]),
		"action_incident": [{"status": get(action, ["actionConfiguration", "status"])} |
			some action in get(body, ["properties", "actions"])
		],
	},
	"unknown": {"expiration": waits(unknown, ["properties", "triggeringLogic", "expirationTimeUtc"])},
}

translation("microsoft.securityinsights/alertrules", _, body, unknown) := {
	"type": {"scheduled": "azurerm_sentinel_alert_rule_scheduled", "nrt": "azurerm_sentinel_alert_rule_nrt"}[lower(body.kind)],
	"after": {
		"enabled": get(body, ["properties", "enabled"]),
		"tactics": get(body, ["properties", "tactics"]),
		"techniques": get(body, ["properties", "techniques"]),
		"entity_mapping": get(body, ["properties", "entityMappings"]),
		"incident": [{"create_incident_enabled": get(body, ["properties", "incidentConfiguration", "createIncident"])}],
	},
	"unknown": {
		"tactics": waits(unknown, ["properties", "tactics"]),
		"techniques": waits(unknown, ["properties", "techniques"]),
		"entity_mapping": waits(unknown, ["properties", "entityMappings"]),
	},
}

# Application Insights spells it DisableLocalAuth in the API, and some write disableLocalAuth.
local_authentication(body) := first_of([opposite(value) |
	some key, value in body.properties
	lower(key) == "disablelocalauth"
])

default local_authentication(_) := null

container_access(null) := "private"

container_access(value) := {"none": "private", "blob": "blob", "container": "container"}[lower(value)] if is_string(value)

# identity and tags are arguments of azapi_resource, and may also stand in the body.
app(after, body) := {
	"tags": first_of([get(after, ["tags"]), get(body, ["tags"])]),
	"identity": identities(after, body),
}

app_unknown(unknown) := {
	"tags": object.get(unknown, "tags", false),
	"identity": object.get(unknown, "identity", false),
}

identities(after, _) := after.identity if count(after.identity) > 0

identities(after, body) := [body.identity] if {
	count(object.get(after, "identity", [])) == 0
	is_object(body.identity)
}

default identities(_, _) := []

first_of(values) := [value | some value in values; value != null][0]

default first_of(_) := null

# snake(properties) renames sourceAddressPrefix to source_address_prefix, and so on.
snake(properties) := {lower(regex.replace(key, `([A-Z])`, "_$1")): value | some key, value in properties}
