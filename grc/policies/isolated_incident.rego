package resilix.isolated_incident

import rego.v1

default eligible := false

valid_context if {
    data.resilix.priority.decision.status == "ok"
    input.opa_decision.input_valid == true
    input.opa_decision.simulation == true
    input.opa_decision.human_approval_required == true
    input.opa_decision.execution_allowed == false
}

eligible if {
    valid_context
    input.opa_decision.classification == "high"
    input.opa_decision.recommended_action == "request_analyst_review"
    input.opa_decision.escalation_required == false
}

eligible if {
    valid_context
    input.opa_decision.classification == "critical"
    input.opa_decision.recommended_action == "request_crisis_review"
    input.opa_decision.escalation_required == true
}

decision := {
    "policy_version": "1.0.0",
    "scope": "ISOLATED_SIMULATION_ONLY",
    "eligible_for_human_approval": eligible,
    "human_approval_required": true,
    "execution_allowed": false
}