# METADATA
# title: Network security rules
# description: >-
#   Who a rule lets in and to which ports, whichever of its arguments says so: the singular ones,
#   the plural ones, or rules written inside the network security group.
package lib.network

import data.lib.plan
import rego.v1

# inbound are the rules that let traffic in, as {address, rule}.
inbound := [entry |
	some entry in array.concat(standalone, inline)
	lower(entry.rule.access) == "allow"
	lower(entry.rule.direction) == "inbound"
]

standalone := [{"address": resource.address, "rule": resource.after} |
	some resource in plan.resources({"azurerm_network_security_rule"})
]

inline := [{"address": sprintf("%s (rule %q)", [resource.address, rule.name]), "rule": rule} |
	some resource in plan.resources({"azurerm_network_security_group"})
	some rule in resource.after.security_rule
]

# texts(rule, one, many) are the values of the singular and the plural argument, in lower case.
texts(rule, one, many) := {lower(text) |
	some text in array.concat([object.get(rule, one, null)], [x | some x in object.get(rule, many, [])])
	is_string(text)
	text != ""
}

sources(rule) := texts(rule, "source_address_prefix", "source_address_prefixes")

# strangers(rule) are the sources that take in people you do not know: every address, or so much of
# the address space that it comes to the same (two halves written one by one, for example), or the
# service tag with the addresses of every Azure customer.
strangers(rule) := (words | merged) | customers if {
	words := {s | some s in sources(rule); s in {"*", "any", "internet"}}
	merged := {cidr | some cidr in net.cidr_merge([with_length(s) | some s in sources(rule); is_address(s)]); is_huge(cidr)}
	customers := {s | some s in sources(rule); regex.match(`^azurecloud(\.|$)`, s)}
}

is_address(text) if net.cidr_is_valid(with_length(text))

with_length(text) := text if contains(text, "/")

with_length(text) := concat("/", [text, "32"]) if not contains(text, "/")

# A sixteenth of the IPv4 space, or an IPv6 range as large as a whole continent has.
is_huge(cidr) if {
	not contains(cidr, ":")
	to_number(split(cidr, "/")[1]) <= 4
}

is_huge(cidr) if {
	contains(cidr, ":")
	to_number(split(cidr, "/")[1]) <= 12
	net.cidr_intersects("2000::/3", cidr)
}

# ports(rule) are the destination ports as [first, last].
ports(rule) := {pair(text) | some text in texts(rule, "destination_port_range", "destination_port_ranges")}

pair("*") := [0, 65535]

pair(text) := [to_number(text), to_number(text)] if regex.match(`^[0-9]+$`, text)

pair(text) := [to_number(first), to_number(last)] if [_, first, last] := regex.find_all_string_submatch_n(`^([0-9]+)-([0-9]+)$`, text, 1)[0]

opens(rule, port) if {
	some [first, last] in ports(rule)
	first <= port
	port <= last
}

# opens_every_port(rule) is true when the ranges reach from 0 or 1 to 65535 without a gap.
opens_every_port(rule) if {
	some [first, _] in ports(rule)
	first <= 1
	every range in ports(rule) {
		goes_on(range[1], ports(rule))
	}
}

goes_on(last, _) if last >= 65535

goes_on(last, ranges) if {
	some [first, next] in ranges
	first <= last + 1
	next > last
}

# carries(rule, protocol) is true when the rule lets the protocol through.
carries(rule, protocol) if lower(rule.protocol) in {"*", protocol}

has_ports(rule) if lower(rule.protocol) in {"*", "tcp", "udp"}
