# METADATA
# title: Custom detection rules that could run all the time do
# description: >-
#   A custom detection rule in Defender XDR with a frequency of PT0S (Continuous, or near real time)
#   looks at events as they come in. Only some queries can: one table from a fixed list, a few
#   operators, no comments. This warns about a rule that meets the conditions and runs on a schedule.
package libredevops.sentinel.detection_rule_prefer_nrt

import rego.v1

# https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules, 17 December 2026
tables := {
	"AlertEvidence", "CloudAppEvents", "DeviceEvents", "DeviceFileCertificateInfo", "DeviceFileEvents",
	"DeviceImageLoadEvents", "DeviceInfo", "DeviceLogonEvents", "DeviceNetworkEvents", "DeviceNetworkInfo",
	"DeviceProcessEvents", "DeviceRegistryEvents", "EmailAttachmentInfo", "EmailEvents",
	"EmailPostDeliveryEvents", "EmailUrlInfo", "IdentityDirectoryEvents", "IdentityLogonEvents",
	"IdentityQueryEvents", "UrlClickEvents", "ABAPAuditLog_C", "ABAPChangeDocsLog_CL", "AWSCloudTrail",
	"AWSGuardDuty", "AuditLogs", "AzureActivity", "CommonSecurityLog", "GCPAuditLogs",
	"MicrosoftGraphActivityLogs", "OfficeActivity", "OktaV2_CL", "Okta_CL", "ProofPointTAPClicksPermitted_CL",
	"ProofPointTAPMessagesDelivered_CL", "ProofpointPOD", "SecurityAlert", "SecurityEvent", "SigninLogs",
}

# https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/data-collection-transformations-kql
operators := {"extend", "parse", "parse-kv", "project", "project-away", "project-rename", "where"}

late_columns := {"LatestDeliveryLocation", "LatestDeliveryAction"}

warn contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type == "msgraph_resource"
	contains(rc.change.after.url, "security/rules/detectionRules")
	body := rc.change.after.body
	not body.isEnabled == false
	body.schedule.frequency != "PT0S"
	table := could_run_all_the_time(body.queryCondition.queryText)
	msg := sprintf("sentinel (info): %s could run all the time (NRT): it reads only %s and uses only operators that allow it; set frequency to PT0S instead of %s", [rc.address, table, body.schedule.frequency])
}

# could_run_all_the_time(query) is the one table the query reads, if the query meets the conditions.
could_run_all_the_time(query) := table if {
	# Without its texts, a query shows a comment only where there is one, and names only what it uses.
	code := regex.replace(query, `@"[^"]*"|@'[^']*'|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'`, `""`)
	not contains(code, "//")
	every operator in found(code, `\|\s*([a-z][a-z-]*)`) {
		operator in operators
	}
	count(found(code, `\b(join|union|externaldata|lookup|invoke|evaluate)\b`)) == 0
	reads := sources(code)
	count(reads) == 1
	some table in reads
	table in tables
	count(found(code, `\b(\w+)\b`) & late_columns) == 0
}

# sources(code) are the names that stand where a table can stand, less those the query itself defines.
sources(code) := (((starts | bound) | nested) | listed) - found(code, `\blet\s+(\w+)\s*=`) if {
	starts := found(code, `(?:^|;)\s*([A-Za-z_]\w*)\s*(?:\||;|$)`)
	bound := found(code, `\blet\s+\w+\s*=\s*([A-Za-z_]\w*)\s*(?:\||;|$)`)
	nested := found(code, `\(\s*([A-Za-z_]\w*)\s*\|`)
	listed := found(code, `\bin~?\s*\(\s*([A-Za-z_]\w*)\s*\)`)
}

found(text, pattern) := {match[1] | some match in regex.find_all_string_submatch_n(pattern, text, -1)}
