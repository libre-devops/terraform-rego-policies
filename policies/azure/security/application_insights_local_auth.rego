# METADATA
# title: Application Insights local authentication
# description: >-
#   Local authentication lets anything with the connection string send telemetry. Prefer Entra-only
#   ingestion (local_authentication_enabled = false with Monitoring Metrics Publisher grants). Also
#   warns when azurerm 4 or azapi leaves the setting out, because it is then on. Informational (warn):
#   visible in the report but it does not fail the build.
package libredevops.security.application_insights_local_auth

import data.lib.plan
import rego.v1

warn contains msg if {
	some component in plan.resources({"azurerm_application_insights"})
	takes_keys(component)
	msg := sprintf("security (info): %s accepts instrumentation-key ingestion; set local_authentication_enabled = false and grant Monitoring Metrics Publisher", [component.address])
}

takes_keys(component) if component.after.local_authentication_enabled == true

# The name azurerm 4 had before, the other way round.
takes_keys(component) if component.after.local_authentication_disabled == false

# On unless somebody turns it off: azurerm 4 shows an argument that is left out as unknown.
takes_keys(component) if {
	plan.left_out(component, "local_authentication_enabled")
	plan.left_out(component, "local_authentication_disabled")
	component.change.type == "azurerm_application_insights"
}

takes_keys(component) if {
	component.change.type == "azapi_resource"
	not plan.is_unknown(component, "local_authentication_enabled")
	component.after.local_authentication_enabled == null
}
