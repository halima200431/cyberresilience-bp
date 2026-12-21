package resilix.isolated_incident_test

import rego.v1
import data.resilix.isolated_incident.decision
import data.resilix.priority_test.fixture

test_high_eligible if {
    x := fixture("high", 4, 4, 4, 240, 60)
    d := decision with input as x
    d.eligible_for_human_approval == true
    d.human_approval_required == true
    d.execution_allowed == false
}

test_critical_eligible if {
    x := fixture("critical", 4, 4, 5, 60, 15)
    d := decision with input as x
    d.eligible_for_human_approval == true
    d.execution_allowed == false
}

test_medium_classified_high if {
    x := fixture("medium", 3, 3, 2, 1440, 480)
    d := decision with input as x
    d.eligible_for_human_approval == true
}

test_low_refused if {
    x := fixture("low", 3, 3, 2, 1440, 480)
    d := decision with input as x
    d.eligible_for_human_approval == false
}

test_missing_context_refused if {
    d := decision with input as {}
    d.eligible_for_human_approval == false
}

test_invalid_decision_refused if {
    x := fixture("high", 4, 4, 4, 240, 60)
    bad := object.union(x, {
        "opa_decision": object.union(
            x.opa_decision, {"input_valid": false}
        )
    })
    d := decision with input as bad
    d.eligible_for_human_approval == false
}

test_no_real_execution if {
    x := fixture("critical", 4, 4, 5, 60, 15)
    bad := object.union(x, {
        "opa_decision": object.union(
            x.opa_decision, {"execution_allowed": true}
        )
    })
    d := decision with input as bad
    d.eligible_for_human_approval == false
    d.execution_allowed == false
}

test_non_simulated_refused if {
    x := fixture("high", 4, 4, 4, 240, 60)
    bad := object.union(x, {
        "opa_decision": object.union(
            x.opa_decision, {"simulation": false}
        )
    })
    d := decision with input as bad
    d.eligible_for_human_approval == false
}

test_inconsistent_escalation_refused if {
    x := fixture("high", 4, 4, 4, 240, 60)
    bad := object.union(x, {
        "opa_decision": object.union(
            x.opa_decision, {"escalation_required": true}
        )
    })
    d := decision with input as bad
    d.eligible_for_human_approval == false
}

test_human_approval_required if {
    x := fixture("high", 4, 4, 4, 240, 60)
    bad := object.union(x, {
        "opa_decision": object.union(
            x.opa_decision, {"human_approval_required": false}
        )
    })
    d := decision with input as bad
    d.eligible_for_human_approval == false
}