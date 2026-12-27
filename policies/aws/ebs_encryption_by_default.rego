package c5scan.aws.ebs_encryption_by_default

metadata := {
	"id": "aws.ebs_encryption_by_default",
	"title": "EBS encryption by default must be enabled for the account",
	"severity": "medium",
}

applies if input.type == "aws_ebs_encryption_by_default"

# True only if explicitly enabled: other values, null and missing all fail.
enabled if input.after.enabled == true

enabled if input.after.enabled == "true"

# The value is only known after apply
undetermined if input.after_unknown.enabled == true

deny contains msg if {
	applies
	not enabled
	not undetermined
	msg := sprintf("%s: EBS encryption by default is not enabled", [input.address])
}

unknown contains msg if {
	applies
	undetermined
	msg := sprintf("%s: enabled is only known after apply", [input.address])
}
