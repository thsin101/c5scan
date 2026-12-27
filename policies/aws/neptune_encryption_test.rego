package c5scan.aws.neptune_encryption_test

import data.c5scan.aws.neptune_encryption as rule

mock_input(after, after_unknown) := {
	"address": "aws_neptune_cluster.a",
	"type": "aws_neptune_cluster",
	"after": after,
	"after_unknown": after_unknown,
}

test_enabled_passes if {
	r := rule.deny with input as mock_input({"storage_encrypted": true}, {})
	count(r) == 0
}

test_enabled_has_no_unknown if {
	r := rule.unknown with input as mock_input({"storage_encrypted": true}, {})
	count(r) == 0
}

test_insecure_value_is_denied if {
	r := rule.deny with input as mock_input({"storage_encrypted": false}, {})
	count(r) == 1
}

test_null_is_denied if {
	r := rule.deny with input as mock_input({"storage_encrypted": null}, {})
	count(r) == 1
}

test_missing_is_denied if {
	r := rule.deny with input as mock_input({}, {})
	count(r) == 1
}

test_unknown_is_not_denied if {
	r := rule.deny with input as mock_input({}, {"storage_encrypted": true})
	count(r) == 0
}

test_unknown_is_reported if {
	r := rule.unknown with input as mock_input({}, {"storage_encrypted": true})
	count(r) == 1
}

test_other_type_is_ignored if {
	r := rule.deny with input as {
		"address": "aws_s3_bucket.a",
		"type": "aws_s3_bucket",
		"after": {},
		"after_unknown": {},
	}
	count(r) == 0
}
