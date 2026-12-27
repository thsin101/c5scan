package c5scan.aws.elb_classic_https_test

import data.c5scan.aws.elb_classic_https as rule

mock_input(after, after_unknown) := {
	"address": "aws_elb.a",
	"type": "aws_elb",
	"after": after,
	"after_unknown": after_unknown,
}

listener(protocol, port) := {
	"lb_protocol": protocol,
	"lb_port": port,
	"instance_protocol": "http",
	"instance_port": 8080,
}

test_https_passes if {
	count(rule.deny) == 0 with input as mock_input({"listener": [listener("https", 443)]}, {})
}

test_ssl_passes if {
	count(rule.deny) == 0 with input as mock_input({"listener": [listener("SSL", 443)]}, {})
}

test_http_is_denied if {
	r := rule.deny with input as mock_input({"listener": [listener("http", 80)]}, {})
	r == {"aws_elb.a: listener[0] accepts plain HTTP on port 80"}
}

test_each_http_listener_is_reported if {
	after := {"listener": [listener("HTTP", 80), listener("https", 443), listener("http", 8080)]}
	count(rule.deny) == 2 with input as mock_input(after, {})
}

test_tcp_is_not_judged if {
	count(rule.deny) == 0 with input as mock_input({"listener": [listener("TCP", 443)]}, {})
}

test_unknown_protocol_is_reported if {
	after := {"listener": [{"lb_port": 80}]}
	after_unknown := {"listener": [{"lb_protocol": true}]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_unknown_listeners_are_reported if {
	count(rule.unknown) == 1 with input as mock_input({}, {"listener": true})
}

test_other_type_is_ignored if {
	after := {"listener": [listener("http", 80)]}
	r := rule.deny with input as {"address": "aws_lb.a", "type": "aws_lb", "after": after, "after_unknown": {}}
	count(r) == 0
}
