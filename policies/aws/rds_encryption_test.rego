package c5scan.aws.rds_encryption_test

import data.c5scan.aws.rds_encryption

test_explicit_false_is_denied if {
	r := rds_encryption.deny with input as {
		"address": "aws_db_instance.a",
		"type": "aws_db_instance",
		"after": {"storage_encrypted": false},
		"after_unknown": {},
	}
	count(r) == 1
}

test_encrypted_passes if {
	r := rds_encryption.deny with input as {
		"address": "aws_db_instance.a",
		"type": "aws_db_instance",
		"after": {"storage_encrypted": true},
		"after_unknown": {},
	}
	count(r) == 0
}

test_null_is_denied if {
	r := rds_encryption.deny with input as {
		"address": "aws_db_instance.a",
		"type": "aws_db_instance",
		"after": {"storage_encrypted": null},
		"after_unknown": {},
	}
	count(r) == 1
}

test_missing_is_denied if {
	r := rds_encryption.deny with input as {
		"address": "aws_db_instance.a",
		"type": "aws_db_instance",
		"after": {},
		"after_unknown": {},
	}
	count(r) == 1
}

test_unknown_is_not_denied if {
	r := rds_encryption.deny with input as {
		"address": "aws_db_instance.a",
		"type": "aws_db_instance",
		"after": {},
		"after_unknown": {"storage_encrypted": true},
	}
	count(r) == 0
}

test_unknown_is_reported if {
	r := rds_encryption.unknown with input as {
		"address": "aws_db_instance.a",
		"type": "aws_db_instance",
		"after": {},
		"after_unknown": {"storage_encrypted": true},
	}
	count(r) == 1
}

test_other_type_is_ignored if {
	r := rds_encryption.deny with input as {
		"address": "aws_db_bucket.a",
		"type": "aws_s3_bucket",
		"after": {},
		"after_unknown": {},
	}
	count(r) == 0
}
