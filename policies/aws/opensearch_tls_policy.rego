package c5scan.aws.opensearch_tls_policy

import data.c5scan.lib.tls_policies

metadata := {
	"id": "aws.opensearch_tls_policy",
	"title": "OpenSearch domains must use a TLS 1.2+ policy with forward secrecy",
	"severity": "medium",
}

applies if input.type == "aws_opensearch_domain"

allowed if input.after.domain_endpoint_options[0].tls_security_policy in tls_policies.opensearch_policies

undetermined if input.after_unknown.domain_endpoint_options == true

undetermined if input.after_unknown.domain_endpoint_options[0] == true

undetermined if input.after_unknown.domain_endpoint_options[0].tls_security_policy == true

deny contains msg if {
	applies
	not allowed
	not undetermined
	msg := sprintf("%s: tls_security_policy is not on the allowlist (TLS 1.2+ with forward secrecy)", [input.address])
}

unknown contains msg if {
	applies
	not allowed
	undetermined
	msg := sprintf("%s: tls_security_policy is only known after apply", [input.address])
}
