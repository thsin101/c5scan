package c5scan.aws.lb_listener_tls_policy

import data.c5scan.lib.tls_policies

metadata := {
	"id": "aws.lb_listener_tls_policy",
	"title": "Load balancer TLS listeners must use a TLS 1.2+ policy with forward secrecy",
	"severity": "medium",
}

listener_types := {"aws_lb_listener", "aws_alb_listener"}

tls_protocols := {"HTTPS", "TLS"}

terminates_tls if upper(input.after.protocol) in tls_protocols

protocol_undetermined if input.after_unknown.protocol == true

applies if {
	input.type in listener_types
	terminates_tls
}

# The protocol could still turn out to be HTTPS or TLS
applies if {
	input.type in listener_types
	protocol_undetermined
}

allowed if input.after.ssl_policy in tls_policies.lb_policies

policy_undetermined if input.after_unknown.ssl_policy == true

deny contains msg if {
	applies
	terminates_tls
	not allowed
	not policy_undetermined
	msg := sprintf("%s: ssl_policy is not on the allowlist (TLS 1.2+ with forward secrecy)", [input.address])
}

unknown contains msg if {
	applies
	terminates_tls
	policy_undetermined
	msg := sprintf("%s: ssl_policy is only known after apply", [input.address])
}

unknown contains msg if {
	applies
	protocol_undetermined
	not allowed
	msg := sprintf("%s: listener protocol is only known after apply", [input.address])
}
