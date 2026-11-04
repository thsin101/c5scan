package c5scan.aws.lb_listener_https_test

import data.c5scan.aws.lb_listener_https as rule

mock_input(after, after_unknown) := {
	"address": "aws_lb_listener.a",
	"type": "aws_lb_listener",
	"after": after,
	"after_unknown": after_unknown,
}

http_with_action(action) := {"protocol": "HTTP", "default_action": [action]}

https_redirect := {"type": "redirect", "redirect": [{"protocol": "HTTPS"}]}

test_https_passes if {
	count(rule.deny) == 0 with input as mock_input({"protocol": "HTTPS"}, {})
	count(rule.unknown) == 0 with input as mock_input({"protocol": "HTTPS"}, {})
}

test_tcp_is_not_flagged if {
	count(rule.deny) == 0 with input as mock_input({"protocol": "TCP"}, {})
}

test_http_with_https_redirect_passes if {
	after := http_with_action(https_redirect)
	count(rule.deny) == 0 with input as mock_input(after, {})
	count(rule.unknown) == 0 with input as mock_input(after, {})
}

test_http_with_forward_is_denied if {
	after := http_with_action({"type": "forward"})
	count(rule.deny) == 1 with input as mock_input(after, {})
}

test_lowercase_http_is_denied if {
	after := {"protocol": "http", "default_action": [{"type": "forward"}]}
	count(rule.deny) == 1 with input as mock_input(after, {})
}

test_redirect_keeping_protocol_is_denied if {
	after := http_with_action({"type": "redirect", "redirect": [{"protocol": "#{protocol}"}]})
	count(rule.deny) == 1 with input as mock_input(after, {})
}

test_redirect_to_http_is_denied if {
	after := http_with_action({"type": "redirect", "redirect": [{"protocol": "HTTP"}]})
	count(rule.deny) == 1 with input as mock_input(after, {})
}

test_redirect_null_protocol_is_denied if {
	after := http_with_action({"type": "redirect", "redirect": [{"protocol": null}]})
	count(rule.deny) == 1 with input as mock_input(after, {})
}

test_redirect_block_missing_is_denied if {
	after := http_with_action({"type": "redirect"})
	count(rule.deny) == 1 with input as mock_input(after, {})
}

test_http_without_action_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"protocol": "HTTP"}, {})
}

test_protocol_null_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"protocol": null}, {})
}

test_protocol_missing_is_denied if {
	count(rule.deny) == 1 with input as mock_input({}, {})
}

test_protocol_false_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"protocol": false}, {})
}

test_unknown_protocol_is_reported if {
	count(rule.deny) == 0 with input as mock_input({}, {"protocol": true})
	count(rule.unknown) == 1 with input as mock_input({}, {"protocol": true})
}

test_unknown_redirect_protocol_is_reported if {
	after := http_with_action({"type": "redirect", "redirect": [{}]})
	after_unknown := {"default_action": [{"redirect": [{"protocol": true}]}]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_unknown_action_type_is_reported if {
	after := http_with_action({})
	after_unknown := {"default_action": [{"type": true}]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_unknown_action_list_is_reported if {
	after := {"protocol": "HTTP"}
	after_unknown := {"default_action": true}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_unknown_target_group_does_not_hide_a_failure if {
	after := http_with_action({"type": "forward"})
	after_unknown := {"default_action": [{"target_group_arn": true}]}
	count(rule.deny) == 1 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 0 with input as mock_input(after, after_unknown)
}

test_alb_alias_is_checked if {
	r := rule.deny with input as {
		"address": "aws_alb_listener.a",
		"type": "aws_alb_listener",
		"after": {"protocol": "HTTP"},
		"after_unknown": {},
	}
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
