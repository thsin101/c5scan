package c5scan.aws.opensearch_https

metadata := {
	"id": "aws.opensearch_https",
	"title": "OpenSearch domains must enforce HTTPS and node-to-node encryption",
	"severity": "high",
}

applies if input.type == "aws_opensearch_domain"

# True only if explicitly enabled: false, null and missing all fail
https_enforced if input.after.domain_endpoint_options[0].enforce_https == true

node_encrypted if input.after.node_to_node_encryption[0].enabled == true

https_undetermined if input.after_unknown.domain_endpoint_options == true

https_undetermined if input.after_unknown.domain_endpoint_options[0] == true

https_undetermined if input.after_unknown.domain_endpoint_options[0].enforce_https == true

node_undetermined if input.after_unknown.node_to_node_encryption == true

node_undetermined if input.after_unknown.node_to_node_encryption[0] == true

node_undetermined if input.after_unknown.node_to_node_encryption[0].enabled == true

deny contains msg if {
	applies
	not https_enforced
	not https_undetermined
	msg := sprintf("%s: HTTPS is not enforced", [input.address])
}

deny contains msg if {
	applies
	not node_encrypted
	not node_undetermined
	msg := sprintf("%s: node-to-node encryption is not enabled", [input.address])
}

unknown contains msg if {
	applies
	not https_enforced
	https_undetermined
	msg := sprintf("%s: HTTPS enforcement is only known after apply", [input.address])
}

unknown contains msg if {
	applies
	not node_encrypted
	node_undetermined
	msg := sprintf("%s: node-to-node encryption is only known after apply", [input.address])
}
