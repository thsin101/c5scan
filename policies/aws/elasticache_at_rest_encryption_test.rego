package c5scan.aws.elasticache_at_rest_encryption_test

import data.c5scan.aws.elasticache_at_rest_encryption

test_enabled_passes if {
	r := elasticache_at_rest_encryption.deny with input as {
		"address": "aws_elasticache_replication_group.a",
		"type": "aws_elasticache_replication_group",
		"after": {"at_rest_encryption_enabled": true},
		"after_unknown": {},
	}
	count(r) == 0
}

test_enabled_has_no_unknown if {
	r := elasticache_at_rest_encryption.unknown with input as {
		"address": "aws_elasticache_replication_group.a",
		"type": "aws_elasticache_replication_group",
		"after": {"at_rest_encryption_enabled": true},
		"after_unknown": {},
	}
	count(r) == 0
}

test_false_is_denied if {
	r := elasticache_at_rest_encryption.deny with input as {
		"address": "aws_elasticache_replication_group.a",
		"type": "aws_elasticache_replication_group",
		"after": {"at_rest_encryption_enabled": false},
		"after_unknown": {},
	}
	count(r) == 1
}

test_null_is_denied if {
	r := elasticache_at_rest_encryption.deny with input as {
		"address": "aws_elasticache_replication_group.a",
		"type": "aws_elasticache_replication_group",
		"after": {"at_rest_encryption_enabled": null},
		"after_unknown": {},
	}
	count(r) == 1
}

test_missing_is_denied if {
	r := elasticache_at_rest_encryption.deny with input as {
		"address": "aws_elasticache_replication_group.a",
		"type": "aws_elasticache_replication_group",
		"after": {},
		"after_unknown": {},
	}
	count(r) == 1
}

test_unknown_is_not_denied if {
	r := elasticache_at_rest_encryption.deny with input as {
		"address": "aws_elasticache_replication_group.a",
		"type": "aws_elasticache_replication_group",
		"after": {},
		"after_unknown": {"at_rest_encryption_enabled": true},
	}
	count(r) == 0
}

test_unknown_is_reported if {
	r := elasticache_at_rest_encryption.unknown with input as {
		"address": "aws_elasticache_replication_group.a",
		"type": "aws_elasticache_replication_group",
		"after": {},
		"after_unknown": {"at_rest_encryption_enabled": true},
	}
	count(r) == 1
}

test_other_type_is_ignored if {
	r := elasticache_at_rest_encryption.deny with input as {
		"address": "aws_elasticache_replication_group.a",
		"type": "aws_s3_bucket",
		"after": {},
		"after_unknown": {},
	}
	count(r) == 0
}

test_string_true_passes if {
	r := elasticache_at_rest_encryption.deny with input as {
		"address": "aws_elasticache_replication_group.a",
		"type": "aws_elasticache_replication_group",
		"after": {"at_rest_encryption_enabled": "true"},
		"after_unknown": {},
	}
	count(r) == 0
}

test_string_false_is_denied if {
	r := elasticache_at_rest_encryption.deny with input as {
		"address": "aws_elasticache_replication_group.a",
		"type": "aws_elasticache_replication_group",
		"after": {"at_rest_encryption_enabled": "false"},
		"after_unknown": {},
	}
	count(r) == 1
}
