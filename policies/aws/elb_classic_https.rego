package c5scan.aws.elb_classic_https

metadata := {
	"id": "aws.elb_classic_https",
	"title": "Classic Load Balancer listeners must not accept plain HTTP",
	"severity": "high",
}

applies if input.type == "aws_elb"

# A Classic Load Balancer cannot redirect HTTP to HTTPS, so an HTTP listener
# always serves unencrypted traffic. TCP listeners are not judged here:
# they can carry TLS end to end, which the plan does not show.
listener_undetermined(i) if input.after_unknown.listener[i] == true

listener_undetermined(i) if input.after_unknown.listener[i].lb_protocol == true

listeners_undetermined if input.after_unknown.listener == true

deny contains msg if {
	applies
	some i, listener in input.after.listener
	upper(listener.lb_protocol) == "HTTP"
	not listener_undetermined(i)
	msg := sprintf("%s: listener[%d] accepts plain HTTP on port %v", [input.address, i, listener.lb_port])
}

unknown contains msg if {
	applies
	listeners_undetermined
	msg := sprintf("%s: listeners are only known after apply", [input.address])
}

unknown contains msg if {
	applies
	some i, _ in input.after.listener
	input.after_unknown.listener[i].lb_protocol == true
	msg := sprintf("%s: protocol of listener[%d] is only known after apply", [input.address, i])
}
