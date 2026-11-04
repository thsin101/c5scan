package c5scan.aws.cloudfront_https

metadata := {
	"id": "aws.cloudfront_https",
	"title": "CloudFront cache behaviors must require HTTPS",
	"severity": "high",
}

behavior_blocks := {"default_cache_behavior", "ordered_cache_behavior"}

allowed_policies := {"https-only", "redirect-to-https"}

applies if input.type == "aws_cloudfront_distribution"

# True only for an explicit allowed value: allow-all, null and missing all fail
https_required(behavior) if behavior.viewer_protocol_policy in allowed_policies

block_undetermined(block) if input.after_unknown[block] == true

behavior_undetermined(block, i) if input.after_unknown[block][i] == true

behavior_undetermined(block, i) if input.after_unknown[block][i].viewer_protocol_policy == true

has_default_behavior if count(input.after.default_cache_behavior) > 0

deny contains msg if {
	applies
	some block in behavior_blocks
	some i, behavior in input.after[block]
	not https_required(behavior)
	not behavior_undetermined(block, i)
	msg := sprintf("%s: %s[%d] does not require HTTPS", [input.address, block, i])
}

deny contains msg if {
	applies
	not has_default_behavior
	not block_undetermined("default_cache_behavior")
	msg := sprintf("%s: default_cache_behavior is not set", [input.address])
}

unknown contains msg if {
	applies
	some block in behavior_blocks
	block_undetermined(block)
	msg := sprintf("%s: %s is only known after apply", [input.address, block])
}

unknown contains msg if {
	applies
	some block in behavior_blocks
	some i, behavior in input.after[block]
	not https_required(behavior)
	behavior_undetermined(block, i)
	msg := sprintf("%s: viewer_protocol_policy of %s[%d] is only known after apply", [input.address, block, i])
}
