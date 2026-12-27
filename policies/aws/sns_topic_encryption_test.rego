package c5scan.aws.sns_topic_encryption_test

import data.c5scan.aws.sns_topic_encryption as rule

mock_input(after, after_unknown) := {
	"address": "aws_sns_topic.a",
	"type": "aws_sns_topic",
	"after": after,
	"after_unknown": after_unknown,
}

test_key_set_passes if {
	r := rule.deny with input as mock_input({"kms_master_key_id": "alias/aws/sns"}, {})
	count(r) == 0
}

test_key_set_has_no_unknown if {
	r := rule.unknown with input as mock_input({"kms_master_key_id": "alias/aws/sns"}, {})
	count(r) == 0
}

test_empty_string_is_denied if {
	r := rule.deny with input as mock_input({"kms_master_key_id": ""}, {})
	count(r) == 1
}

test_null_is_denied if {
	r := rule.deny with input as mock_input({"kms_master_key_id": null}, {})
	count(r) == 1
}

test_missing_is_denied if {
	r := rule.deny with input as mock_input({}, {})
	count(r) == 1
}

test_non_string_is_denied if {
	r := rule.deny with input as mock_input({"kms_master_key_id": true}, {})
	count(r) == 1
}

test_unknown_is_not_denied if {
	r := rule.deny with input as mock_input({}, {"kms_master_key_id": true})
	count(r) == 0
}

test_unknown_is_reported if {
	r := rule.unknown with input as mock_input({}, {"kms_master_key_id": true})
	count(r) == 1
}

test_other_type_is_ignored if {
	r := rule.deny with input as {"address": "aws_s3_bucket.a", "type": "aws_s3_bucket", "after": {}, "after_unknown": {}}
	count(r) == 0
}
