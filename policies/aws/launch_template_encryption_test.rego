package c5scan.aws.launch_template_encryption_test

import data.c5scan.aws.launch_template_encryption as rule

mock_input(after, after_unknown) := {
	"address": "aws_launch_template.a",
	"type": "aws_launch_template",
	"after": after,
	"after_unknown": after_unknown,
}

mapping(device, encrypted) := {"device_name": device, "ebs": [{"encrypted": encrypted, "snapshot_id": ""}]}

test_string_true_passes if {
	after := {"block_device_mappings": [mapping("/dev/xvda", "true")]}
	count(rule.deny) == 0 with input as mock_input(after, {})
	count(rule.unknown) == 0 with input as mock_input(after, {})
}

test_bool_true_passes if {
	count(rule.deny) == 0 with input as mock_input({"block_device_mappings": [mapping("/dev/xvda", true)]}, {})
}

test_false_is_denied if {
	r := rule.deny with input as mock_input({"block_device_mappings": [mapping("/dev/xvda", "false")]}, {})
	r == {"aws_launch_template.a: block_device_mappings[0] (/dev/xvda) is not encrypted"}
}

test_empty_string_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"block_device_mappings": [mapping("/dev/xvda", "")]}, {})
}

test_null_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"block_device_mappings": [mapping("/dev/xvda", null)]}, {})
}

test_each_mapping_is_checked if {
	after := {"block_device_mappings": [
		mapping("/dev/xvda", "true"),
		mapping("/dev/sdb", "false"),
		mapping("/dev/sdc", ""),
	]}
	count(rule.deny) == 2 with input as mock_input(after, {})
}

test_mapping_without_ebs_is_ignored if {
	after := {"block_device_mappings": [{"device_name": "/dev/sdd", "virtual_name": "ephemeral0", "ebs": []}]}
	count(rule.deny) == 0 with input as mock_input(after, {})
}

test_snapshot_volume_is_unknown if {
	ebs := {"encrypted": "", "snapshot_id": "snap-123"}
	after := {"block_device_mappings": [{"device_name": "/dev/sdb", "ebs": [ebs]}]}
	count(rule.deny) == 0 with input as mock_input(after, {})
	count(rule.unknown) == 1 with input as mock_input(after, {})
}

test_unknown_value_is_reported if {
	after := {"block_device_mappings": [{"device_name": "/dev/xvda", "ebs": [{}]}]}
	after_unknown := {"block_device_mappings": [{"ebs": [{"encrypted": true}]}]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_no_mappings_passes if {
	count(rule.deny) == 0 with input as mock_input({}, {})
}

test_other_type_is_ignored if {
	after := {"block_device_mappings": [mapping("/dev/xvda", "false")]}
	r := rule.deny with input as {"address": "aws_instance.a", "type": "aws_instance", "after": after, "after_unknown": {}}
	count(r) == 0
}
