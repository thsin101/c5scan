package c5scan.aws.opensearch_at_rest_encryption

metadata := {
	"id": "aws.opensearch_at_rest_encryption",
	"title": "OpenSearch domains must be encrypted at rest",
	"severity": "high",
}

applies if input.type == "aws_opensearch_domain"

# True only if explicitly enabled: false, null and a missing block all fail
enabled if input.after.encrypt_at_rest[0].enabled == true

undetermined if input.after_unknown.encrypt_at_rest == true

undetermined if input.after_unknown.encrypt_at_rest[0] == true

undetermined if input.after_unknown.encrypt_at_rest[0].enabled == true

deny contains msg if {
	applies
	not enabled
	not undetermined
	msg := sprintf("%s: encryption at rest is not enabled", [input.address])
}

unknown contains msg if {
	applies
	not enabled
	undetermined
	msg := sprintf("%s: encryption at rest is only known after apply", [input.address])
}
