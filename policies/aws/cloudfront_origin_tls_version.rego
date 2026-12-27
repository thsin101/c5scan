package c5scan.aws.cloudfront_origin_tls_version

import data.c5scan.lib.tls_policies

metadata := {
	"id": "aws.cloudfront_origin_tls_version",
	"title": "CloudFront must not offer protocols older than TLS 1.2 to custom origins",
	"severity": "medium",
}

applies if input.type == "aws_cloudfront_distribution"

origin_undetermined(i) if input.after_unknown.origin[i] == true

origin_undetermined(i) if input.after_unknown.origin[i].custom_origin_config == true

origin_undetermined(i) if input.after_unknown.origin[i].custom_origin_config[0] == true

origin_undetermined(i) if {
	config := input.after_unknown.origin[i].custom_origin_config[0]
	config.origin_ssl_protocols == true
}

weak_protocols(config) := {p |
	some p in config.origin_ssl_protocols
	p in tls_policies.cloudfront_weak_origin_protocols
}

deny contains msg if {
	applies
	some i, origin in input.after.origin
	some config in origin.custom_origin_config
	weak := weak_protocols(config)
	count(weak) > 0
	not origin_undetermined(i)
	msg := sprintf(
		"%s: origin[%d] (%v) allows protocols older than TLS 1.2: %v",
		[input.address, i, origin.origin_id, sort(weak)],
	)
}

unknown contains msg if {
	applies
	some i, origin in input.after.origin
	origin_undetermined(i)
	msg := sprintf(
		"%s: origin_ssl_protocols of origin[%d] (%v) is only known after apply",
		[input.address, i, origin.origin_id],
	)
}
