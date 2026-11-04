package c5scan.aws.rds_encryption

metadata := {
	"id": "aws.rds_encryption",
	"title": "RDS instance storage must be encrypted",
	"severity": "high",
}

# The rule only looks at RDS instances
applies if input.type == "aws_db_instance"

# True only if encryption is explicitly enabled
encrypted if input.after.storage_encrypted == true

# The value is only known after apply
undetermined if input.after_unknown.storage_encrypted == true

deny contains msg if {
	applies
	not encrypted
	not undetermined
	msg := sprintf("%s: storage encryption is not enabled", [input.address])
}

unknown contains msg if {
	applies
	undetermined
	msg := sprintf("%s: storage encryption is only known after apply", [input.address])
}
