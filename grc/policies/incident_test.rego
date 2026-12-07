# RESILIX AI - OPA Policy Tests
# RESILIXAI-45

package resilix.incident

import rego.v1

base_input := {
	"incident_id": "INC-TEST-001",
	"risk_id": "RISK-001",
	"service_id": "SVC-PORTAL-DEMO",
	"attack_type": "DDoS",
	"severity": "normal",
	"simulation": true,
}

# T01 - Normal incident.

test_normal_classification if {
	d := decision with input as base_input

	d.input_valid == true
	d.classification == "normal"
	d.escalation_required == false
	d.recommended_action == "continue_monitoring"
}

# T02 - Low severity.

test_low_classification if {
	payload := object.union(base_input, {"severity": "low"})
	d := decision with input as payload

	d.classification == "normal"
}

# T03 - Medium severity.

test_medium_classification if {
	payload := object.union(base_input, {"severity": "medium"})
	d := decision with input as payload

	d.classification == "high"
}

# T04 - High severity.

test_high_classification if {
	payload := object.union(base_input, {"severity": "high"})
	d := decision with input as payload

	d.classification == "high"
	d.escalation_required == false
	d.recommended_action == "request_analyst_review"
}

# T05 - Critical incident.

test_critical_escalation if {
	payload := object.union(base_input, {"severity": "critical"})
	d := decision with input as payload

	d.classification == "critical"
	d.escalation_required == true
	d.recommended_action == "request_crisis_review"
}

# T06 - Unknown severity.

test_unknown_severity if {
	payload := object.union(base_input, {"severity": "unknown"})
	d := decision with input as payload

	d.input_valid == false
	d.classification == "invalid"
	d.recommended_action == "request_manual_review"
}

# T07 - Missing severity.

test_missing_severity if {
	payload := object.remove(base_input, ["severity"])
	d := decision with input as payload

	d.input_valid == false
	d.classification == "invalid"
}

# T08 - Non-simulated incident.

test_non_simulated_incident if {
	payload := object.union(base_input, {
		"simulation": false,
		"severity": "critical",
	})

	d := decision with input as payload

	d.input_valid == false
	d.classification == "invalid"
	d.execution_allowed == false
}

# T09 - Missing risk identifier.

test_missing_risk_identifier if {
	payload := object.remove(base_input, ["risk_id"])
	d := decision with input as payload

	d.input_valid == false
	d.classification == "invalid"
}

# T10 - No real action permitted.

test_no_real_action if {
	every severity in [
		"normal", "low", "medium",
		"moderate", "high", "critical", "unknown",
	] {
		payload := object.union(base_input, {
			"severity": severity,
		})

		d := decision with input as payload

		d.execution_allowed == false
		d.human_approval_required == true
	}
}

# T11 - Decision traceability.

test_decision_traceability if {
	d := decision with input as base_input

	d.risk_id == base_input.risk_id
	d.service_id == base_input.service_id
	d.incident_id == base_input.incident_id
	d.policy_version == "1.0.0"
	d.reason != ""
}

# T12 - Invalid input type.

test_invalid_input_type if {
	d := decision with input as "invalid data"

	d.input_valid == false
	d.classification == "invalid"
	d.execution_allowed == false
}

# T13 - Missing simulation flag.

test_missing_simulation_flag if {
	payload := object.remove(base_input, ["simulation"])
	d := decision with input as payload

	d.classification == "invalid"
	d.input_valid == false
}
