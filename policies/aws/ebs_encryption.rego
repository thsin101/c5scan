package c5scan.aws.ebs_encryption

metadata := {
	"id": "aws.ebs_encryption",
	"title": "EBS volumes must be encrypted",
	"severity": "high",
}

applies if input.type == "aws_ebs_volume"

# True only if explicitly enabled: false, null and missing all fail
enabled if input.after.encrypted == true

# The value is only known after apply
undetermined if input.after_unknown.encrypted == true

deny contains msg if {
	applies
	not enabled
	not undetermined
	msg := sprintf("%s: volume encryption is not enabled", [input.address])
}

unknown contains msg if {
	applies
	undetermined
	msg := sprintf("%s: volume encryption is only known after apply", [input.address])
}
