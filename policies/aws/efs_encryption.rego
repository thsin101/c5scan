package c5scan.aws.efs_encryption

metadata := {
	"id": "aws.efs_encryption",
	"title": "EFS file systems must be encrypted",
	"severity": "high",
}

applies if input.type == "aws_efs_file_system"

# True only if explicitly enabled: false, null and missing all fail
enabled if input.after.encrypted == true

# The value is only known after apply
undetermined if input.after_unknown.encrypted == true

deny contains msg if {
	applies
	not enabled
	not undetermined
	msg := sprintf("%s: file system encryption is not enabled", [input.address])
}

unknown contains msg if {
	applies
	undetermined
	msg := sprintf("%s: file system encryption is only known after apply", [input.address])
}
