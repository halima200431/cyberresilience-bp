package resilix.priority_test

import rego.v1
import data.resilix.priority.decision

fixture(severity, p, i, bia, rto, rpo) := result if {
    classes := {"low":"normal", "medium":"high", "high":"high", "critical":"critical"}
    actions := {"normal":"continue_monitoring", "high":"request_analyst_review", "critical":"request_crisis_review"}
    cl := classes[severity]
    c := {"risk_id":"RISK-001", "service_id":"SVC-PORTAL-DEMO", "attack_type":"DDoS"}
    result := {
        "context": object.union(c, {"risk_score":p*i, "business_criticality":bia, "rto_minutes":rto, "rpo_minutes":rpo, "simulation":true, "recovery_objectives_hypothetical":true}),
        "assessment":{"probability":p, "impact":i, "risk_score":p*i, "assessment_basis":"inherent"},
        "opa_decision":object.union(c, {"incident_id":"INC-TEST", "source_severity":severity, "classification":cl, "recommended_action":actions[cl], "escalation_required":cl=="critical", "simulation":true, "input_valid":true, "human_approval_required":true, "execution_allowed":false}),
    }
}

test_ten_scenarios if {
    cases := [
        ["critical",4,4,4,240,60,"P2"],
        ["high",4,4,4,240,60,"P2"],
        ["low",4,4,4,240,60,"P3"],
        ["high",4,3,4,240,60,"P3"],
        ["critical",4,3,4,240,60,"P2"],
        ["high",4,4,4,240,60,"P2"],
        ["high",3,5,5,60,15,"P2"],
        ["critical",3,3,2,1440,480,"P2"],
        ["medium",3,3,2,1440,480,"P3"],
        ["critical",3,5,5,60,15,"P1"],
    ]
    every row in cases {
        x := fixture(row[0],row[1],row[2],row[3],row[4],row[5])
        d := decision with input as x
        d.status == "ok"
        d.priority == row[6]
        d.recommended_action == x.opa_decision.recommended_action
        d.escalation_required == x.opa_decision.escalation_required
        d.execution_allowed == false
        d.human_approval_required == true
    }
}

test_p4 if {
    x := fixture("low",3,3,2,1440,480)
    d := decision with input as x
    d.priority == "P4"
}

test_rto_trigger if {
    x := fixture("critical",3,3,2,60,480)
    d := decision with input as x
    d.priority == "P1"
}

test_rpo_trigger if {
    x := fixture("critical",3,3,2,1440,15)
    d := decision with input as x
    d.priority == "P1"
}

test_bia_trigger if {
    x := fixture("critical",3,3,5,1440,480)
    d := decision with input as x
    d.priority == "P1"
}

test_invalid_missing_context if {
    d := decision with input as {}
    d.status == "invalid"
    d.priority == null
}

test_invalid_unsafe_decision if {
    x := fixture("critical",3,3,2,1440,480)
    bad := object.union(x, {"opa_decision":object.union(x.opa_decision,{"execution_allowed":true})})
    d := decision with input as bad
    d.status == "invalid"
}

test_invalid_score if {
    x := fixture("high",4,4,4,240,60)
    bad := object.union(x, {"context":object.union(x.context,{"risk_score":1})})
    d := decision with input as bad
    d.status == "invalid"
}

test_invalid_correlation if {
    x := fixture("high",4,4,4,240,60)
    bad := object.union(x, {"opa_decision":object.union(x.opa_decision,{"risk_id":"RISK-999"})})
    d := decision with input as bad
    d.status == "invalid"
}

test_invalid_escalation if {
    x := fixture("critical",4,4,4,240,60)
    bad := object.union(x, {"opa_decision":object.union(x.opa_decision,{"escalation_required":false})})
    d := decision with input as bad
    d.status == "invalid"
}
