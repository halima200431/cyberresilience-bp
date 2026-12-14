# Experimental business prioritisation; legacy escalation remains authoritative.
package resilix.priority

import rego.v1

default decision := {"status": "invalid", "priority": null, "reason": "Invalid or inconsistent simulated GRC decision"}

severity_classes := {"low": "normal", "medium": "high", "high": "high", "critical": "critical"}
actions := {"normal": "continue_monitoring", "high": "request_analyst_review", "critical": "request_crisis_review"}

bounded_integer(x, lo, hi) if {
    is_number(x)
    floor(x) == x
    x >= lo
    x <= hi
}

valid if {
    c := input.context
    a := input.assessment
    d := input.opa_decision
    c.simulation == true
    c.recovery_objectives_hypothetical == true
    d.simulation == true
    d.input_valid == true
    d.human_approval_required == true
    d.execution_allowed == false
    is_string(d.incident_id)
    trim_space(d.incident_id) != ""
    is_string(c.risk_id)
    regex.match("^RISK-[0-9]{3}$", c.risk_id)
    is_string(c.service_id)
    trim_space(c.service_id) != ""
    is_string(c.attack_type)
    trim_space(c.attack_type) != ""
    d.risk_id == c.risk_id
    d.service_id == c.service_id
    d.attack_type == c.attack_type
    d.classification == severity_classes[d.source_severity]
    d.recommended_action == actions[d.classification]
    is_boolean(d.escalation_required)
    d.escalation_required == (d.classification == "critical")
    a.assessment_basis == "inherent"
    bounded_integer(a.probability, 1, 5)
    bounded_integer(a.impact, 1, 5)
    a.risk_score == a.probability * a.impact
    c.risk_score == a.risk_score
    bounded_integer(c.business_criticality, 1, 5)
    is_number(c.rto_minutes)
    floor(c.rto_minutes) == c.rto_minutes
    c.rto_minutes >= 1
    is_number(c.rpo_minutes)
    floor(c.rpo_minutes) == c.rpo_minutes
    c.rpo_minutes >= 0
}

vital if input.context.business_criticality == 5
vital if input.context.rto_minutes <= 60
vital if input.context.rpo_minutes <= 15

sensitive if vital
sensitive if input.context.risk_score >= 16

priority := "P1" if {
    input.opa_decision.classification == "critical"
    vital
} else := "P2" if {
    input.opa_decision.classification == "critical"
} else := "P2" if {
    input.opa_decision.classification == "high"
    sensitive
} else := "P3" if {
    input.opa_decision.classification == "high"
} else := "P3" if {
    input.opa_decision.classification == "normal"
    sensitive
} else := "P4" if {
    input.opa_decision.classification == "normal"
}

reasons := {
    "P1": "Critical incident on a vital service",
    "P2": "Critical incident or elevated incident with sensitive business context",
    "P3": "Elevated incident or low severity with sensitive business context",
    "P4": "Low severity without sensitive business context",
}

decision := {
    "status": "ok",
    "policy_version": "0.1.0",
    "incident_id": input.opa_decision.incident_id,
    "risk_id": input.context.risk_id,
    "service_id": input.context.service_id,
    "priority": priority,
    "reason": reasons[priority],
    "risk_score": input.context.risk_score,
    "business_criticality": input.context.business_criticality,
    "rto_minutes": input.context.rto_minutes,
    "rpo_minutes": input.context.rpo_minutes,
    "recommended_action": input.opa_decision.recommended_action,
    "escalation_required": input.opa_decision.escalation_required,
    "human_approval_required": true,
    "execution_allowed": false,
    "simulation": true,
} if valid
