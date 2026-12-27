package c5scan.aws.api_gateway_tls_policy

import data.c5scan.lib.tls_policies

metadata := {
	"id": "aws.api_gateway_tls_policy",
	"title": "API Gateway custom domains must require TLS 1.2 or newer",
	"severity": "medium",
}

applies if input.type == "aws_api_gateway_domain_name"

allowed if tls_policies.api_gateway_policy_allowed(input.after.security_policy)

undetermined if input.after_unknown.security_policy == true

deny contains msg if {
	applies
	not allowed
	not undetermined
	msg := sprintf("%s: security_policy does not require TLS 1.2 or newer", [input.address])
}

unknown contains msg if {
	applies
	undetermined
	msg := sprintf("%s: security_policy is only known after apply", [input.address])
}
