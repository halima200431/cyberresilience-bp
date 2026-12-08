# RESILIX AI - GRC Policy as Code
# RESILIXAI-42 - Incident classification
# Author: Asma Bensassi Nour

package resilix.incident

import rego.v1

policy_version := "1.0.0"

# Safe input handling.

default incident := {}

incident := input if {
	is_object(input)
}

# Supported incident severity levels.

severity_map := {
	"normal": "normal",
	"low": "normal",
	"medium": "high",
	"moderate": "high",
	"high": "high",
	"critical": "critical",
}

# Validate required input fields.

default valid_input := false

valid_input if {
	incident.simulation == true

	is_string(incident.incident_id)
	trim_space(incident.incident_id) != ""

	is_string(incident.risk_id)
	regex.match("^RISK-[0-9]{3}$", incident.risk_id)

	is_string(incident.service_id)
	trim_space(incident.service_id) != ""

	is_string(incident.attack_type)
	trim_space(incident.attack_type) != ""

	is_string(incident.severity)
	incident.severity in object.keys(severity_map)
}

# Classification policy.

default classification := "invalid"

classification := severity_map[incident.severity] if {
	valid_input
}
