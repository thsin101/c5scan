package c5scan.aws.neptune_encryption

metadata := {
	"id": "aws.neptune_encryption",
	"title": "Neptune cluster storage must be encrypted",
	"severity": "high",
}

applies if input.type == "aws_neptune_cluster"

# True only if explicitly enabled: other values, null and missing all fail.
# The AWS provider defaults this to false.
enabled if input.after.storage_encrypted == true

# The value is only known after apply
undetermined if input.after_unknown.storage_encrypted == true

deny contains msg if {
	applies
	not enabled
	not undetermined
	msg := sprintf("%s: storage encryption is not enabled", [input.address])
}

unknown contains msg if {
	applies
	undetermined
	msg := sprintf("%s: storage_encrypted is only known after apply", [input.address])
}
