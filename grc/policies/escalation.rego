# RESILIX AI - GRC Policy as Code
# RESILIXAI-43 - Incident escalation
# Author: Asma Bensassi Nour

package resilix.incident

import rego.v1

# Critical incident escalation.

default escalation_required := false

escalation_required if {
	classification == "critical"
}

# Recommended actions.

action_map := {
	"normal": "continue_monitoring",
	"high": "request_analyst_review",
	"critical": "request_crisis_review",
	"invalid": "request_manual_review",
}

recommended_action := action_map[classification]

# Decision explanations.

reason_map := {
	"normal": "Incident severity classified as normal.",
	"high": "Elevated severity requires analyst review.",
	"critical": "Critical severity requires crisis review.",
	"invalid": "Missing, invalid or non-simulated input.",
}

decision_reason := reason_map[classification]

# Final traceable decision.

decision := {
	"policy_version": policy_version,
	"incident_id": object.get(incident, "incident_id", null),
	"risk_id": object.get(incident, "risk_id", null),
	"service_id": object.get(incident, "service_id", null),
	"attack_type": object.get(incident, "attack_type", null),
	"source_severity": object.get(incident, "severity", null),
	"input_valid": valid_input,
	"classification": classification,
	"escalation_required": escalation_required,
	"recommended_action": recommended_action,
	"reason": decision_reason,
	"simulation": true,
	"human_approval_required": true,
	"execution_allowed": false,
}
