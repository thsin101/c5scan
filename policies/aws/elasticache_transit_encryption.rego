package c5scan.aws.elasticache_transit_encryption

metadata := {
	"id": "aws.elasticache_transit_encryption",
	"title": "ElastiCache replication groups must encrypt data in transit",
	"severity": "high",
}

applies if input.type == "aws_elasticache_replication_group"

# True only if explicitly enabled: false, null and missing all fail
enabled if input.after.transit_encryption_enabled == true

# The value is only known after apply
undetermined if input.after_unknown.transit_encryption_enabled == true

deny contains msg if {
	applies
	not enabled
	not undetermined
	msg := sprintf("%s: encryption in transit is not enabled", [input.address])
}

unknown contains msg if {
	applies
	undetermined
	msg := sprintf("%s: encryption in transit is only known after apply", [input.address])
}
