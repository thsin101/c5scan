package c5scan.aws.cloudfront_https_test

import data.c5scan.aws.cloudfront_https as rule

mock_input(after, after_unknown) := {
	"address": "aws_cloudfront_distribution.a",
	"type": "aws_cloudfront_distribution",
	"after": after,
	"after_unknown": after_unknown,
}

default_with(behavior) := {"default_cache_behavior": [behavior]}

https_only := {"viewer_protocol_policy": "https-only"}

allow_all := {"viewer_protocol_policy": "allow-all"}

test_https_only_passes if {
	count(rule.deny) == 0 with input as mock_input(default_with(https_only), {})
	count(rule.unknown) == 0 with input as mock_input(default_with(https_only), {})
}

test_redirect_to_https_passes if {
	after := default_with({"viewer_protocol_policy": "redirect-to-https"})
	count(rule.deny) == 0 with input as mock_input(after, {})
}

test_allow_all_is_denied if {
	count(rule.deny) == 1 with input as mock_input(default_with(allow_all), {})
}

test_false_is_denied if {
	after := default_with({"viewer_protocol_policy": false})
	count(rule.deny) == 1 with input as mock_input(after, {})
}

test_null_is_denied if {
	after := default_with({"viewer_protocol_policy": null})
	count(rule.deny) == 1 with input as mock_input(after, {})
}

test_field_missing_is_denied if {
	count(rule.deny) == 1 with input as mock_input(default_with({}), {})
}

test_default_behavior_missing_is_denied if {
	count(rule.deny) == 1 with input as mock_input({}, {})
}

test_default_behavior_empty_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"default_cache_behavior": []}, {})
}

test_ordered_allow_all_is_denied if {
	after := {
		"default_cache_behavior": [https_only],
		"ordered_cache_behavior": [https_only, allow_all],
	}
	r := rule.deny with input as mock_input(after, {})
	r == {"aws_cloudfront_distribution.a: ordered_cache_behavior[1] does not require HTTPS"}
}

test_unknown_value_is_reported if {
	after := default_with({})
	after_unknown := {"default_cache_behavior": [{"viewer_protocol_policy": true}]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_unknown_block_is_reported if {
	after_unknown := {"default_cache_behavior": true}
	count(rule.deny) == 0 with input as mock_input({}, after_unknown)
	count(rule.unknown) == 1 with input as mock_input({}, after_unknown)
}

test_unknown_behavior_is_reported if {
	after := {"default_cache_behavior": [https_only], "ordered_cache_behavior": [null]}
	after_unknown := {"ordered_cache_behavior": [true]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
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
