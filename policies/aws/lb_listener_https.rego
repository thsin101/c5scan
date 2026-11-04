package c5scan.aws.lb_listener_https

metadata := {
	"id": "aws.lb_listener_https",
	"title": "Load balancer HTTP listeners must redirect to HTTPS",
	"severity": "high",
}

listener_types := {"aws_lb_listener", "aws_alb_listener"}

applies if input.type in listener_types

is_http if upper(input.after.protocol) == "HTTP"

has_protocol if is_string(input.after.protocol)

protocol_undetermined if input.after_unknown.protocol == true

# True only for an explicit redirect to HTTPS. The provider's default redirect
# protocol, "#{protocol}", keeps HTTP and therefore fails.
redirects_to_https if {
	some action in input.after.default_action
	action.type == "redirect"
	some redirect in action.redirect
	upper(redirect.protocol) == "HTTPS"
}

action_undetermined if input.after_unknown.default_action == true

action_undetermined if {
	some action in input.after_unknown.default_action
	action == true
}

action_undetermined if {
	some action in input.after_unknown.default_action
	action.type == true
}

action_undetermined if {
	some action in input.after_unknown.default_action
	action.redirect == true
}

action_undetermined if {
	some action in input.after_unknown.default_action
	some redirect in action.redirect
	redirect == true
}

action_undetermined if {
	some action in input.after_unknown.default_action
	some redirect in action.redirect
	redirect.protocol == true
}

deny contains msg if {
	applies
	is_http
	not redirects_to_https
	not action_undetermined
	msg := sprintf("%s: HTTP listener does not redirect to HTTPS", [input.address])
}

deny contains msg if {
	applies
	not has_protocol
	not protocol_undetermined
	msg := sprintf("%s: listener protocol is not set", [input.address])
}

unknown contains msg if {
	applies
	protocol_undetermined
	msg := sprintf("%s: listener protocol is only known after apply", [input.address])
}

unknown contains msg if {
	applies
	is_http
	not redirects_to_https
	action_undetermined
	msg := sprintf("%s: default action is only known after apply", [input.address])
}
