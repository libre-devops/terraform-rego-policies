package libredevops.security.network_security_rule_management_ports

import rego.v1

_rule(settings) := object.union({"name": "t", "access": "Allow", "direction": "Inbound", "protocol": "Tcp"}, settings)

_plan(type, after) := {"resource_changes": [{
	"address": sprintf("%s.t", [type]),
	"mode": "managed",
	"type": type,
	"change": {"after": after},
}]}

_standalone(settings) := _plan("azurerm_network_security_rule", _rule(settings))

test_warns_on_internet_ssh if {
	count(warn) == 1 with input as _standalone({"source_address_prefix": "Internet", "destination_port_range": "22"})
}

test_warns_on_rdp_in_range if {
	count(warn) == 1 with input as _standalone({"source_address_prefix": "*", "destination_port_range": "3000-4000"})
}

test_one_warning_names_every_port if {
	some message in warn with input as _standalone({"source_address_prefix": "*", "destination_port_ranges": ["443", "22", "5985-5986"]})
	contains(message, "management ports 22, 5985, 5986;")
}

test_rdp_uses_udp_too if {
	count(warn) == 1 with input as _standalone({"protocol": "Udp", "source_address_prefix": "*", "destination_port_range": "3389"})
	count(warn) == 0 with input as _standalone({"protocol": "Udp", "source_address_prefix": "*", "destination_port_range": "22"})
}

# The any-any policy reports it.
test_silent_on_a_rule_that_opens_every_port if {
	count(warn) == 0 with input as _standalone({"source_address_prefix": "*", "destination_port_range": "*"})
}

test_silent_on_scoped_source if {
	count(warn) == 0 with input as _standalone({"source_address_prefix": "192.168.0.0/24", "destination_port_range": "22"})
}

test_silent_on_https if {
	count(warn) == 0 with input as _standalone({"source_address_prefix": "Internet", "destination_port_range": "443"})
}
