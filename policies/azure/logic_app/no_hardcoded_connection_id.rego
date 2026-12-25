# METADATA
# title: Logic App connections come from the parameters
# description: >-
#   Actions and triggers refer to a connection through the $connections parameter
#   (@parameters('$connections')[...]['connectionId']), never by a resource id written into the body,
#   per the Libre DevOps Logic App standard. Informational (warn): visible in the report but it does
#   not fail the build.
package libredevops.logicapp.no_hardcoded_connection_id

import data.lib.logic_app
import rego.v1

# Resource ids are not case-sensitive.
literals(value) := {text |
	walk(value, [_, text])
	is_string(text)
	contains(lower(text), "/providers/microsoft.web/connections/")
}

warn contains msg if {
	some part in logic_app.parts
	some literal in literals(object.get(part.body, "inputs", {}))
	msg := sprintf("logic app standard (info): %s: %q has the id of a connection written into it (%s); use @parameters('$connections')[...]['connectionId']", [part.address, part.name, regex.replace(literal, `^.*/`, ".../")])
}
