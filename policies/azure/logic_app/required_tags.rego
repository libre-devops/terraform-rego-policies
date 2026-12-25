# METADATA
# title: Logic App carries the required tags
# description: >-
#   Logic Apps, Consumption or Standard, carry the five tags of the Libre DevOps Logic App standard:
#   hidden-title (the portal shows it as the subtitle), environment, managed-by, owner and
#   cost-centre. The names are compared without case and hyphens, as managedBy and costCentre are fine
#   too. Informational (warn): visible in the report but it does not fail the build.
package libredevops.logicapp.required_tags

import data.lib.logic_app
import rego.v1

required := ["hidden-title", "environment", "managed-by", "owner", "cost-centre"]

# One warning for each app, with every tag it lacks.
warn contains msg if {
	some app in logic_app.apps
	not app.unknown.tags == true
	present := filled(app) | waiting(app)
	missing := [key | some key in required; not plain(key) in present]
	count(missing) > 0
	msg := sprintf("logic app standard (info): %s lacks the tags %s", [app.address, concat(", ", missing)])
}

filled(app) := {plain(key) |
	some key, value in app.after.tags
	trim_space(value) != ""
}

# A tag whose value is known only after the apply is there.
waiting(app) := {plain(key) |
	some key, waits in app.unknown.tags
	waits == true
}

# Azure does not look at the case of a tag's name. The naming convention writes managedBy where the
# Logic App standard writes managed-by; both count.
plain(key) := lower(replace(key, "-", ""))
