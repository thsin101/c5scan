package c5scan.aws.lb_listener_tls_policy_test

import data.c5scan.aws.lb_listener_tls_policy as rule

mock_input(after, after_unknown) := {
	"address": "aws_lb_listener.a",
	"type": "aws_lb_listener",
	"after": after,
	"after_unknown": after_unknown,
}

good_policy := "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"

test_allowed_policy_passes if {
	after := {"protocol": "HTTPS", "ssl_policy": good_policy}
	rule.applies with input as mock_input(after, {})
	count(rule.deny) == 0 with input as mock_input(after, {})
	count(rule.unknown) == 0 with input as mock_input(after, {})
}

test_allowed_policy_on_tls_listener_passes if {
	after := {"protocol": "TLS", "ssl_policy": good_policy}
	count(rule.deny) == 0 with input as mock_input(after, {})
}

test_old_policy_is_denied if {
	after := {"protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-2016-08"}
	count(rule.deny) == 1 with input as mock_input(after, {})
}

test_tls12_policy_without_forward_secrecy_is_denied if {
	after := {"protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-TLS-1-2-2017-01"}
	count(rule.deny) == 1 with input as mock_input(after, {})
}

test_tls_listener_with_old_policy_is_denied if {
	after := {"protocol": "TLS", "ssl_policy": "ELBSecurityPolicy-2016-08"}
	count(rule.deny) == 1 with input as mock_input(after, {})
}

test_false_policy_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"protocol": "HTTPS", "ssl_policy": false}, {})
}

test_null_policy_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"protocol": "HTTPS", "ssl_policy": null}, {})
}

test_missing_policy_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"protocol": "HTTPS"}, {})
}

test_unknown_policy_is_reported if {
	after := {"protocol": "HTTPS"}
	after_unknown := {"ssl_policy": true}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_unknown_protocol_is_reported if {
	after := {"ssl_policy": "ELBSecurityPolicy-2016-08"}
	after_unknown := {"protocol": true}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_unknown_protocol_with_allowed_policy_passes if {
	after := {"ssl_policy": good_policy}
	after_unknown := {"protocol": true}
	count(rule.unknown) == 0 with input as mock_input(after, after_unknown)
}

test_http_listener_does_not_apply if {
	not rule.applies with input as mock_input({"protocol": "HTTP"}, {})
}

test_alb_alias_is_checked if {
	r := rule.deny with input as {
		"address": "aws_alb_listener.a",
		"type": "aws_alb_listener",
		"after": {"protocol": "HTTPS"},
		"after_unknown": {},
	}
	count(r) == 1
}

test_other_type_does_not_apply if {
	not rule.applies with input as {
		"address": "aws_s3_bucket.a",
		"type": "aws_s3_bucket",
		"after": {"protocol": "HTTPS"},
		"after_unknown": {},
	}
}
