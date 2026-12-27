package c5scan.aws.cloudfront_origin_https

metadata := {
	"id": "aws.cloudfront_origin_https",
	"title": "CloudFront must connect to custom origins over HTTPS",
	"severity": "high",
}

applies if input.type == "aws_cloudfront_distribution"

# Only custom origins (web servers, load balancers) are checked.
# match-viewer passes: aws.cloudfront_https already requires HTTPS from viewers,
# so CloudFront then also uses HTTPS to the origin.
allowed_policies := {"https-only", "match-viewer"}

origin_undetermined(i) if input.after_unknown.origin[i] == true

origin_undetermined(i) if input.after_unknown.origin[i].custom_origin_config == true

origin_undetermined(i) if input.after_unknown.origin[i].custom_origin_config[0] == true

origin_undetermined(i) if input.after_unknown.origin[i].custom_origin_config[0].origin_protocol_policy == true

deny contains msg if {
	applies
	some i, origin in input.after.origin
	some config in origin.custom_origin_config
	not config.origin_protocol_policy in allowed_policies
	not origin_undetermined(i)
	msg := sprintf(
		"%s: origin[%d] (%v) does not use HTTPS to the origin",
		[input.address, i, origin.origin_id],
	)
}

unknown contains msg if {
	applies
	input.after_unknown.origin == true
	msg := sprintf("%s: origins are only known after apply", [input.address])
}

unknown contains msg if {
	applies
	some i, origin in input.after.origin
	origin_undetermined(i)
	msg := sprintf(
		"%s: origin_protocol_policy of origin[%d] (%v) is only known after apply",
		[input.address, i, origin.origin_id],
	)
}
