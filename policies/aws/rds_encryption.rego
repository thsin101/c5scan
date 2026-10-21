package c5scan.aws.rds_encryption

# The rule only looks at RDS instances
applies if input.type == "aws_db_instance"

# True only if encryption is explicitly enabled
encrypted if input.after.storage_encrypted == true

deny contains msg if {
	applies
	not encrypted
	not input.after_unknown.storage_encrypted
	msg := sprintf("%s: storage encryption is not enabled", [input.address])
}