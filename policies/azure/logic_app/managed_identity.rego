# METADATA
# title: Logic App has a managed identity
# description: >-
#   A Logic App runs as a managed identity, so that its connections sign in as the app and never as a
#   person or with a stored secret, per the Libre DevOps Logic App standard. An identity that is known
#   only after the apply is left alone. Informational (warn): visible in the report but it does not
#   fail the build.
package libredevops.logicapp.managed_identity

import data.lib.logic_app
import data.lib.plan
import rego.v1

warn contains msg if {
	some app in logic_app.apps
	not plan.is_unknown(app, "identity")
	not has_identity(app)
	msg := sprintf("logic app standard (info): %s has no managed identity; connections must sign in as the app, never as a person or with a stored secret", [app.address])
}

has_identity(app) if {
	some identity in app.after.identity
	contains(lower(identity.type), "assigned")
}
