package c5scan.aws.ebs_encryption_test

import data.c5scan.aws.ebs_encryption

test_enabled_passes if {
	r := ebs_encryption.deny with input as {
		"address": "aws_ebs_volume.a",
		"type": "aws_ebs_volume",
		"after": {"encrypted": true},
		"after_unknown": {},
	}
	count(r) == 0
}

test_enabled_has_no_unknown if {
	r := ebs_encryption.unknown with input as {
		"address": "aws_ebs_volume.a",
		"type": "aws_ebs_volume",
		"after": {"encrypted": true},
		"after_unknown": {},
	}
	count(r) == 0
}

test_false_is_denied if {
	r := ebs_encryption.deny with input as {
		"address": "aws_ebs_volume.a",
		"type": "aws_ebs_volume",
		"after": {"encrypted": false},
		"after_unknown": {},
	}
	count(r) == 1
}

test_null_is_denied if {
	r := ebs_encryption.deny with input as {
		"address": "aws_ebs_volume.a",
		"type": "aws_ebs_volume",
		"after": {"encrypted": null},
		"after_unknown": {},
	}
	count(r) == 1
}

test_missing_is_denied if {
	r := ebs_encryption.deny with input as {
		"address": "aws_ebs_volume.a",
		"type": "aws_ebs_volume",
		"after": {},
		"after_unknown": {},
	}
	count(r) == 1
}

test_unknown_is_not_denied if {
	r := ebs_encryption.deny with input as {
		"address": "aws_ebs_volume.a",
		"type": "aws_ebs_volume",
		"after": {},
		"after_unknown": {"encrypted": true},
	}
	count(r) == 0
}

test_unknown_is_reported if {
	r := ebs_encryption.unknown with input as {
		"address": "aws_ebs_volume.a",
		"type": "aws_ebs_volume",
		"after": {},
		"after_unknown": {"encrypted": true},
	}
	count(r) == 1
}

test_other_type_is_ignored if {
	r := ebs_encryption.deny with input as {
		"address": "aws_ebs_volume.a",
		"type": "aws_s3_bucket",
		"after": {},
		"after_unknown": {},
	}
	count(r) == 0
}
