package grc.github.branch_protection

default compliant := false
default reasons := []

compliant if {
    input.evidence.branch_protection == true
    input.evidence.required_reviews >= 2
}

reasons contains "BRANCH_PROTECTION_DISABLED" if {
    input.evidence.branch_protection != true
}

reasons contains "INSUFFICIENT_REQUIRED_REVIEWS" if {
    input.evidence.required_reviews < 2
}
