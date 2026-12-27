package c5scan.aws.redshift_encryption

metadata := {
	"id": "aws.redshift_encryption",
	"title": "Redshift clusters must be encrypted at rest",
	"severity": "high",
}

applies if input.type == "aws_redshift_cluster"

# True only if explicitly enabled: other values, null and missing all fail.
# Newer AWS provider versions default this to true and may plan it as a string.
enabled if input.after.encrypted == true

enabled if input.after.encrypted == "true"

# The value is only known after apply
undetermined if input.after_unknown.encrypted == true

deny contains msg if {
	applies
	not enabled
	not undetermined
	msg := sprintf("%s: encryption at rest is not enabled", [input.address])
}

unknown contains msg if {
	applies
	undetermined
	msg := sprintf("%s: encrypted is only known after apply", [input.address])
}
