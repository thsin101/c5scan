package c5scan.aws.elasticache_at_rest_encryption

metadata := {
	"id": "aws.elasticache_at_rest_encryption",
	"title": "ElastiCache replication groups must be encrypted at rest",
	"severity": "high",
}

applies if input.type == "aws_elasticache_replication_group"

# True only if explicitly enabled: false, null and missing all fail.
# The AWS provider (seen in 6.71.0) plans this attribute as the string "true".
enabled if input.after.at_rest_encryption_enabled == true

enabled if input.after.at_rest_encryption_enabled == "true"

# The value is only known after apply
undetermined if input.after_unknown.at_rest_encryption_enabled == true

deny contains msg if {
	applies
	not enabled
	not undetermined
	msg := sprintf("%s: encryption at rest is not enabled", [input.address])
}

unknown contains msg if {
	applies
	undetermined
	msg := sprintf("%s: encryption at rest is only known after apply", [input.address])
}
