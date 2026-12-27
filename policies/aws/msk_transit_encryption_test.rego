package c5scan.aws.msk_transit_encryption_test

import data.c5scan.aws.msk_transit_encryption as rule

mock_input(after, after_unknown) := {
	"address": "aws_msk_cluster.a",
	"type": "aws_msk_cluster",
	"after": after,
	"after_unknown": after_unknown,
}

with_transit(client, cluster) := {"encryption_info": [{"encryption_in_transit": [{
	"client_broker": client,
	"in_cluster": cluster,
}]}]}

test_tls_passes if {
	count(rule.deny) == 0 with input as mock_input(with_transit("TLS", true), {})
	count(rule.unknown) == 0 with input as mock_input(with_transit("TLS", true), {})
}

test_missing_block_keeps_secure_default if {
	count(rule.deny) == 0 with input as mock_input({}, {})
}

test_plaintext_is_denied if {
	r := rule.deny with input as mock_input(with_transit("PLAINTEXT", true), {})
	r == {"aws_msk_cluster.a: client_broker allows unencrypted connections (PLAINTEXT)"}
}

test_tls_plaintext_is_denied if {
	count(rule.deny) == 1 with input as mock_input(with_transit("TLS_PLAINTEXT", true), {})
}

test_in_cluster_false_is_denied if {
	r := rule.deny with input as mock_input(with_transit("TLS", false), {})
	r == {"aws_msk_cluster.a: in_cluster encryption between brokers is not enabled"}
}

test_null_values_are_denied if {
	count(rule.deny) == 2 with input as mock_input(with_transit(null, null), {})
}

test_unknown_values_are_reported if {
	after := {"encryption_info": [{"encryption_in_transit": [{}]}]}
	after_unknown := {"encryption_info": [{"encryption_in_transit": [{"client_broker": true, "in_cluster": true}]}]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 2 with input as mock_input(after, after_unknown)
}

test_unknown_block_is_reported_once if {
	count(rule.unknown) == 1 with input as mock_input({}, {"encryption_info": true})
}

test_other_type_is_ignored if {
	r := rule.deny with input as {"address": "aws_s3_bucket.a", "type": "aws_s3_bucket", "after": {}, "after_unknown": {}}
	count(r) == 0
}
