package c5scan.aws.instance_block_device_encryption_test

import data.c5scan.aws.instance_block_device_encryption as rule

mock_input(after, after_unknown) := {
	"address": "aws_instance.a",
	"type": "aws_instance",
	"after": after,
	"after_unknown": after_unknown,
}

encrypted_root := {"root_block_device": [{"encrypted": true}]}

test_encrypted_devices_pass if {
	after := {
		"root_block_device": [{"encrypted": true}],
		"ebs_block_device": [{"encrypted": true}, {"encrypted": true}],
	}
	count(rule.deny) == 0 with input as mock_input(after, {})
	count(rule.unknown) == 0 with input as mock_input(after, {})
}

test_root_false_is_denied if {
	r := rule.deny with input as mock_input({"root_block_device": [{"encrypted": false}]}, {})
	r == {"aws_instance.a: root_block_device[0] is not encrypted"}
}

test_root_null_is_denied if {
	r := rule.deny with input as mock_input({"root_block_device": [{"encrypted": null}]}, {})
	count(r) == 1
}

test_root_field_missing_is_denied if {
	r := rule.deny with input as mock_input({"root_block_device": [{}]}, {})
	count(r) == 1
}

test_ebs_false_is_denied if {
	after := {
		"root_block_device": [{"encrypted": true}],
		"ebs_block_device": [{"encrypted": true}, {"encrypted": false}],
	}
	r := rule.deny with input as mock_input(after, {})
	r == {"aws_instance.a: ebs_block_device[1] is not encrypted"}
}

test_ebs_null_is_denied if {
	after := {
		"root_block_device": [{"encrypted": true}],
		"ebs_block_device": [{"encrypted": null}],
	}
	r := rule.deny with input as mock_input(after, {})
	count(r) == 1
}

test_ebs_field_missing_is_denied if {
	after := {
		"root_block_device": [{"encrypted": true}],
		"ebs_block_device": [{}],
	}
	r := rule.deny with input as mock_input(after, {})
	count(r) == 1
}

test_no_ebs_devices_pass if {
	count(rule.deny) == 0 with input as mock_input(encrypted_root, {})
}

test_every_bad_device_is_reported if {
	after := {
		"root_block_device": [{"encrypted": false}],
		"ebs_block_device": [{"encrypted": false}, {"encrypted": false}],
	}
	r := rule.deny with input as mock_input(after, {})
	count(r) == 3
}

test_root_missing_is_denied if {
	r := rule.deny with input as mock_input({}, {})
	count(r) == 1
}

test_root_null_list_is_denied if {
	r := rule.deny with input as mock_input({"root_block_device": null}, {})
	count(r) == 1
}

test_root_empty_list_is_denied if {
	r := rule.deny with input as mock_input({"root_block_device": []}, {})
	count(r) == 1
}

test_unknown_value_is_not_denied if {
	after := {"root_block_device": [{}]}
	after_unknown := {"root_block_device": [{"encrypted": true}]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
}

test_unknown_value_is_reported if {
	after := {"root_block_device": [{}]}
	after_unknown := {"root_block_device": [{"encrypted": true}]}
	r := rule.unknown with input as mock_input(after, after_unknown)
	r == {"aws_instance.a: encryption of root_block_device[0] is only known after apply"}
}

test_unknown_device_is_reported if {
	after := {"root_block_device": [null]}
	after_unknown := {"root_block_device": [true]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_unknown_block_lists_are_reported if {
	after_unknown := {"root_block_device": true, "ebs_block_device": true}
	count(rule.deny) == 0 with input as mock_input({}, after_unknown)
	count(rule.unknown) == 2 with input as mock_input({}, after_unknown)
}

test_explicit_false_wins_over_unknown_sibling if {
	after := {"root_block_device": [{"encrypted": false}]}
	after_unknown := {"ebs_block_device": true}
	count(rule.deny) == 1 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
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
