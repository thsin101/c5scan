package c5scan.aws.kinesis_stream_encryption

metadata := {
	"id": "aws.kinesis_stream_encryption",
	"title": "Kinesis data streams must use server-side encryption",
	"severity": "high",
}

applies if input.type == "aws_kinesis_stream"

# True only if explicitly enabled: other values, null and missing all fail.
# The AWS provider defaults encryption_type to NONE.
enabled if input.after.encryption_type == "KMS"

# The value is only known after apply
undetermined if input.after_unknown.encryption_type == true

deny contains msg if {
	applies
	not enabled
	not undetermined
	msg := sprintf("%s: server-side encryption is not enabled", [input.address])
}

unknown contains msg if {
	applies
	undetermined
	msg := sprintf("%s: encryption_type is only known after apply", [input.address])
}
