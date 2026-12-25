# METADATA
# title: NSG management ports open to the internet
# description: >-
#   SSH (22), RDP (3389) and WinRM (5985, 5986) open to strangers are what password guessing looks
#   for; use Bastion, a VPN or just-in-time access instead. A rule that opens every port is reported
#   by the any-any policy. Informational (warn): visible in the report but it does not fail the build.
package libredevops.security.network_security_rule_management_ports

import data.lib.network
import rego.v1

# SSH, RDP and WinRM over TCP. RDP also uses UDP.
management_ports := {
	"tcp": {22, 3389, 5985, 5986},
	"udp": {3389},
}

exposed(rule) := {port |
	some protocol, wanted in management_ports
	network.carries(rule, protocol)
	some port in wanted
	network.opens(rule, port)
}

warn contains msg if {
	some entry in network.inbound
	strangers := network.strangers(entry.rule)
	count(strangers) > 0

	# A rule that opens every port has its own warning.
	not network.opens_every_port(entry.rule)
	open := exposed(entry.rule)
	count(open) > 0
	msg := sprintf("security (info): %s lets %s in on management ports %s; use Bastion, a VPN or just-in-time access", [entry.address, concat(" and ", sort(strangers)), concat(", ", [format_int(port, 10) | some port in sort(open)])])
}
