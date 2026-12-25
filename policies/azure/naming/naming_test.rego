package libredevops.naming

import data.lib.naming_standard as standard
import rego.v1

_bad := "Not_A Convention-Name!"

_change(tf_type, after) := {
	"address": sprintf("%s.this", [tf_type]),
	"mode": "managed",
	"type": tf_type,
	"change": {"actions": ["create"], "after": after},
}

_plan(tf_type, name) := {"resource_changes": [_change(tf_type, {"name": name})]}

_azapi(arm_type, name) := {"resource_changes": [_change("azapi_resource", {"name": name, "type": arm_type})]}

# One resource of every azurerm type in the convention, named by its argument.
_every_type(name_for) := {"resource_changes": [rc |
	some tf_type, ids in standard.azurerm_types
	attribute := object.get(standard.name_attributes, tf_type, "name")
	rc := _change(tf_type, {attribute: name_for[tf_type]})
]}

test_every_example_raises_no_warning if {
	examples := {tf_type: standard.resources[ids[0]].example | some tf_type, ids in standard.azurerm_types}
	count(warn) == 0 with input as _every_type(examples)
}

test_every_type_warns_on_a_bad_name if {
	bad := {tf_type: _bad | some tf_type, _ in standard.azurerm_types}
	messages := warn with input as _every_type(bad)
	every tf_type, _ in standard.azurerm_types {
		some message in messages
		regex.match(sprintf(`[ ,]%s\.this \(`, [tf_type]), message)
	}
}

test_storage_account if {
	count(warn) == 0 with input as _plan("azurerm_storage_account", "saldouksprd001")
	count(warn) == 0 with input as _plan("azurerm_storage_account", "saldouksprdmgt001")
	count(warn) == 1 with input as _plan("azurerm_storage_account", "stldouksprd01")
	count(warn) == 1 with input as _plan("azurerm_storage_account", "SALDOUKSPRD001")
}

test_resource_group_is_numbered_like_everything_else if {
	count(warn) == 0 with input as _plan("azurerm_resource_group", "rg-ldo-uks-prd-001")
	count(warn) == 0 with input as _plan("azurerm_resource_group", "rg-ldo-uks-prd-mgt-001")
	count(warn) == 0 with input as _plan("azurerm_resource_group", "rg-ldo-uks-prd")
	count(warn) == 1 with input as _plan("azurerm_resource_group", "rg-ldo-uks-live-001")
}

test_numbering_is_three_digits if {
	count(warn) == 1 with input as _plan("azurerm_key_vault", "kv-ldo-uks-prd-01")
	count(warn) == 1 with input as _plan("azurerm_key_vault", "kv-ldo-uks-prd-0001")
}

test_infix_is_letters if {
	count(warn) == 1 with input as _plan("azurerm_key_vault", "kv-ld0-uks-prd-001")
}

test_region_may_end_in_a_number if {
	count(warn) == 0 with input as _plan("azurerm_key_vault", "kv-ldo-eus2-prd-001")
	count(warn) == 0 with input as _plan("azurerm_storage_account", "saldoeus2prd001")
	count(warn) == 1 with input as _plan("azurerm_key_vault", "kv-ldo-eus22-prd-001")
}

test_no_hyphens_where_azure_refuses_them if {
	count(warn) == 0 with input as _plan("azurerm_batch_account", "baldouksprd001")
	count(warn) == 1 with input as _plan("azurerm_batch_account", "ba-ldo-uks-prd-001")
}

test_length_is_checked if {
	# dcra-${purpose} matches any purpose, but the name is 3-64 characters.
	association := "azurerm_monitor_data_collection_rule_association"
	count(warn) == 0 with input as _plan(association, "dcra-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	count(warn) == 1 with input as _plan(association, "dcra-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
}

test_a_type_in_several_entries_accepts_any if {
	count(warn) == 0 with input as _plan("azurerm_lb", "lbi-ldo-uks-prd-001")
	count(warn) == 0 with input as _plan("azurerm_lb", "lbe-ldo-uks-prd-001")
	count(warn) == 1 with input as _plan("azurerm_lb", "lb-ldo-uks-prd-001")
}

test_virtual_machine_purpose_is_an_approved_value if {
	count(warn) == 0 with input as _plan("azurerm_windows_virtual_machine", "vm-app-ldo-uks-dev-002")
	count(warn) == 0 with input as _plan("azurerm_linux_virtual_machine", "vm-dbs-ldo-uks-prd-001")
	count(warn) == 1 with input as _plan("azurerm_windows_virtual_machine", "vm-wkr-ldo-uks-dev-002")
}

test_windows_scale_set_name_is_not_its_host_name if {
	count(warn) == 0 with input as _plan("azurerm_windows_virtual_machine_scale_set", "vmssldouksprd001")
}

test_names_derived_from_another_resource if {
	count(warn) == 0 with input as _plan("azurerm_managed_disk", "datadisk001-vm-app-ldo-uks-prd-001")
	count(warn) == 0 with input as _plan("azurerm_managed_disk", "osdisk-vm-app-ldo-uks-prd-001")
	count(warn) == 1 with input as _plan("azurerm_managed_disk", "datadisk01-vm-app-ldo-uks-prd-001")
	count(warn) == 0 with input as _plan("azurerm_web_application_firewall_policy", "waf-agw-ldo-uks-prd-001")
}

test_the_mandated_endpoint_association_name if {
	count(warn) == 0 with input as _plan("azurerm_monitor_data_collection_rule_association", "configurationAccessEndpoint")
	count(warn) == 0 with input as _plan("azurerm_monitor_data_collection_rule_association", "dcra-linux-baseline")
}

test_name_from_another_argument if {
	product := {"resource_changes": [_change("azurerm_api_management_product", {"product_id": "Bad Product"})]}
	count(warn) == 1 with input as product
	named := {"resource_changes": [_change("azurerm_api_management_product", {"product_id": "apipr-example-product"})]}
	count(warn) == 0 with input as named
}

test_azapi_resource_by_arm_type if {
	count(warn) == 0 with input as _azapi("Microsoft.CognitiveServices/accounts/projects@2025-09-01", "aifp-ldo-uks-prd-001")
	count(warn) == 1 with input as _azapi("Microsoft.CognitiveServices/accounts/projects@2025-09-01", "badname")
	count(warn) == 1 with input as _azapi("microsoft.cognitiveservices/ACCOUNTS/projects@2025-09-01", "badname")
}

test_azapi_resource_of_a_type_the_convention_lacks if {
	count(warn) == 0 with input as _azapi("Microsoft.Example/widgets@2025-01-01", "badname")
}

test_a_type_the_convention_lacks if {
	count(warn) == 0 with input as _plan("azurerm_example_widget", "badname")
}

test_name_unknown_at_plan_time if {
	count(warn) == 0 with input as {"resource_changes": [_change("azurerm_storage_account", {})]}
}

test_a_deleted_resource if {
	deleted := object.union(_change("azurerm_storage_account", null), {"change": {"actions": ["delete"], "after": null}})
	count(warn) == 0 with input as {"resource_changes": [deleted]}
}

test_a_data_source if {
	read := object.union(_change("azurerm_storage_account", {"name": "badname"}), {"mode": "data"})
	count(warn) == 0 with input as {"resource_changes": [read]}
}

test_the_message_says_what_is_wrong if {
	warn == {"naming (info): Storage Account name does not start with sa, such as saldouksprd001: azurerm_storage_account.this (badname)"} with input as _plan("azurerm_storage_account", "badname")
	warn == {"naming (info): names no stage (poc, mvp, dev, tst, stg, uat, ppd or prd): azurerm_resource_group.this (rg-ldo-uks-live-001)"} with input as _plan("azurerm_resource_group", "rg-ldo-uks-live-001")
}

test_one_warning_covers_what_is_wrong_in_the_same_way if {
	warn == {"naming (info): Key Vault name does not start with kv-, such as kv-ldo-uks-prd-001: azurerm_key_vault.a (vault-a), azurerm_key_vault.b (vault-b)"} with input as {"resource_changes": [
		object.union(_change("azurerm_key_vault", {"name": "vault-a"}), {"address": "azurerm_key_vault.a"}),
		object.union(_change("azurerm_key_vault", {"name": "vault-b"}), {"address": "azurerm_key_vault.b"}),
	]}
}

# A resource that already exists cannot take another name without being replaced.
test_a_resource_that_exists if {
	kept := object.union(_change("azurerm_storage_account", {"name": "badname"}), {"change": {"actions": ["update"], "after": {"name": "badname"}}})
	count(warn) == 0 with input as {"resource_changes": [kept]}
	replaced := object.union(_change("azurerm_storage_account", {"name": "badname"}), {"change": {"actions": ["delete", "create"], "after": {"name": "badname"}}})
	count(warn) == 1 with input as {"resource_changes": [replaced]}
}

# Azure looks for these by a name it chose itself.
test_names_that_azure_prescribes if {
	count(warn) == 0 with input as _plan("azurerm_private_dns_zone", "privatelink.vaultcore.azure.net")
	count(warn) == 0 with input as _plan("azurerm_subnet", "AzureBastionSubnet")
	count(warn) == 0 with input as _azapi("Microsoft.Network/virtualNetworks/subnets@2024-05-01", "GatewaySubnet")
	count(warn) == 1 with input as _plan("azurerm_subnet", "BastionSubnet")
}

_site(kind, name) := {"resource_changes": [_change("azapi_resource", {"name": name, "type": "Microsoft.Web/sites@2024-04-01", "body": {"kind": kind}})]}

# One ARM type makes web apps, function apps and logic apps, and its kind tells them apart.
test_a_site_is_named_by_its_kind if {
	count(warn) == 1 with input as _site("functionapp,workflowapp", "func-ldo-uks-prd-001")
	count(warn) == 0 with input as _site("functionapp,linux", "func-ldo-uks-prd-001")
}
