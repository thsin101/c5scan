package c5scan.aws.cloudfront_tls_version

import data.c5scan.lib.tls_policies

metadata := {
	"id": "aws.cloudfront_tls_version",
	"title": "CloudFront viewer certificates must require TLSv1.2_2021 or newer",
	"severity": "medium",
}

applies if input.type == "aws_cloudfront_distribution"

allowed if input.after.viewer_certificate[0].minimum_protocol_version in tls_policies.cloudfront_min_versions

undetermined if input.after_unknown.viewer_certificate == true

undetermined if input.after_unknown.viewer_certificate[0] == true

undetermined if input.after_unknown.viewer_certificate[0].minimum_protocol_version == true

deny contains msg if {
	applies
	not allowed
	not undetermined
	msg := sprintf("%s: viewer_certificate.minimum_protocol_version is older than TLSv1.2_2021", [input.address])
}

unknown contains msg if {
	applies
	not allowed
	undetermined
	msg := sprintf("%s: viewer_certificate.minimum_protocol_version is only known after apply", [input.address])
}
