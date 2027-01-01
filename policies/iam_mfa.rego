package grc.entra_id.iam_mfa

default compliant := false
default reasons := []

compliant if {
    input.evidence.mfa_enforced == true
    input.evidence.pim_eligible == true
}

reasons contains "MFA_NOT_ENFORCED" if {
    input.evidence.mfa_enforced != true
}

reasons contains "PIM_NOT_ELIGIBLE" if {
    input.evidence.pim_eligible != true
}
