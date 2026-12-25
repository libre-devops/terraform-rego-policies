package libredevops.security.network_security_rule_any_any

import rego.v1

_rule(settings) := object.union({"name": "t", "access": "Allow", "direction": "Inbound", "protocol": "Tcp"}, settings)

_plan(type, after) := {"resource_changes": [{
	"address": sprintf("%s.t", [type]),
	"mode": "managed",
	"type": type,
	"change": {"after": after},
}]}

_standalone(settings) := _plan("azurerm_network_security_rule", _rule(settings))

_inline(settings) := _plan("azurerm_network_security_group", {"name": "nsg-t", "security_rule": [_rule(settings)]})

test_warns_on_standalone_any_any if {
	count(warn) == 1 with input as _standalone({"source_address_prefix": "*", "destination_port_range": "*"})
}

test_warns_on_inline_any_any if {
	count(warn) == 1 with input as _inline({"source_address_prefix": "0.0.0.0/0", "destination_port_range": "0-65535"})
}

# Everybody, written in other ways.
test_warns_on_every_spelling_of_anywhere if {
	count(warn) == 1 with input as _standalone({"source_address_prefix": "::/0", "destination_port_range": "*"})
	count(warn) == 1 with input as _standalone({"source_address_prefixes": ["0.0.0.0/1", "128.0.0.0/1"], "destination_port_range": "*"})
	count(warn) == 1 with input as _standalone({"source_address_prefix": "AzureCloud.uksouth", "destination_port_range": "*"})
}

test_warns_on_ranges_that_join_up if {
	count(warn) == 1 with input as _standalone({"source_address_prefix": "*", "destination_port_ranges": ["0-3388", "3389-65535"]})
}

test_silent_on_ranges_with_a_gap if {
	count(warn) == 0 with input as _standalone({"source_address_prefix": "*", "destination_port_ranges": ["1-3388", "3390-65535"]})
}

test_silent_on_single_port if {
	count(warn) == 0 with input as _standalone({"source_address_prefix": "*", "destination_port_range": "443"})
}

test_silent_on_scoped_source if {
	count(warn) == 0 with input as _standalone({"source_address_prefix": "10.0.0.0/8", "destination_port_range": "*"})
	count(warn) == 0 with input as _standalone({"source_address_prefix": "VirtualNetwork", "destination_port_range": "*"})
}

# Ping has no ports, so its rules name them all.
test_silent_on_ping if {
	count(warn) == 0 with input as _standalone({"protocol": "Icmp", "source_address_prefix": "*", "destination_port_range": "*"})
}

test_silent_on_deny_and_outbound if {
	count(warn) == 0 with input as _standalone({"access": "Deny", "source_address_prefix": "*", "destination_port_range": "*"})
	count(warn) == 0 with input as _standalone({"direction": "Outbound", "source_address_prefix": "*", "destination_port_range": "*"})
}

test_reads_azapi if {
	properties := {"access": "Allow", "direction": "Inbound", "protocol": "*", "sourceAddressPrefix": "*", "destinationPortRange": "*"}
	count(warn) == 1 with input as _plan("azapi_resource", {"name": "t", "type": "Microsoft.Network/networkSecurityGroups/securityRules@2024-05-01", "body": {"properties": properties}})
	count(warn) == 1 with input as _plan("azapi_resource", {"name": "nsg-t", "type": "Microsoft.Network/networkSecurityGroups@2024-05-01", "body": {"properties": {"securityRules": [{"name": "t", "properties": properties}]}}})
}
