package grc.exceptions

default allow := false

allow if {
	input.exception.status == "APPROVED"
	not expired
	within_ttl
}

expired if {
	input.exception.expires_at_epoch <= input.now_epoch
}

within_ttl if {
	max_days := object.get(input.policy, "max_ttl_days", 90)
	ttl_seconds := max_days * 86400
	(input.exception.expires_at_epoch - input.exception.created_at_epoch) <= ttl_seconds
}
