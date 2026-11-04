package c5scan.aws.rds_cluster_encryption

metadata := {
	"id": "aws.rds_cluster_encryption",
	"title": "RDS cluster storage must be encrypted",
	"severity": "high",
}

applies if input.type == "aws_rds_cluster"

# True only if explicitly enabled: false, null and missing all fail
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
	msg := sprintf("%s: storage encryption is only known after apply", [input.address])
}
