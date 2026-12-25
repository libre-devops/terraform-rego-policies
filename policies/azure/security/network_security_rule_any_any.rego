# METADATA
# title: NSG any-any rules
# description: >-
#   An inbound Allow rule from strangers to every port is an open door, not a rule. Strangers are
#   every address, however it is written (*, Internet, 0.0.0.0/0, ::/0, two halves), and the
#   AzureCloud tag, which covers every Azure customer. Reads rules of their own and rules written
#   inside the group. Informational (warn): visible in the report but it does not fail the build.
package libredevops.security.network_security_rule_any_any

import data.lib.network
import rego.v1

warn contains msg if {
	some entry in network.inbound
	strangers := network.strangers(entry.rule)
	count(strangers) > 0
	network.has_ports(entry.rule)
	network.opens_every_port(entry.rule)
	msg := sprintf("security (info): %s lets %s in on every port; name the ports and the sources", [entry.address, concat(" and ", sort(strangers))])
}
