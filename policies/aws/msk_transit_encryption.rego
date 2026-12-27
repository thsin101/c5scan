package c5scan.aws.msk_transit_encryption

metadata := {
	"id": "aws.msk_transit_encryption",
	"title": "MSK clusters must encrypt data in transit",
	"severity": "high",
}

applies if input.type == "aws_msk_cluster"

# Both settings default to the secure value (client_broker = TLS, in_cluster = true).
# So only an explicit insecure value fails; a missing block keeps the AWS default.
transit := input.after.encryption_info[0].encryption_in_transit[0]

transit_unknown := input.after_unknown.encryption_info[0].encryption_in_transit[0]

block_undetermined if input.after_unknown.encryption_info == true

block_undetermined if input.after_unknown.encryption_info[0] == true

block_undetermined if input.after_unknown.encryption_info[0].encryption_in_transit == true

block_undetermined if transit_unknown == true

client_undetermined if block_undetermined

client_undetermined if transit_unknown.client_broker == true

cluster_undetermined if block_undetermined

cluster_undetermined if transit_unknown.in_cluster == true

# TLS_PLAINTEXT and PLAINTEXT allow unencrypted client connections
client_insecure if {
	is_string(transit.client_broker)
	transit.client_broker != "TLS"
}

client_insecure if transit.client_broker == null

cluster_insecure if transit.in_cluster == false

cluster_insecure if transit.in_cluster == null

deny contains msg if {
	applies
	client_insecure
	not client_undetermined
	msg := sprintf("%s: client_broker allows unencrypted connections (%v)", [input.address, transit.client_broker])
}

deny contains msg if {
	applies
	cluster_insecure
	not cluster_undetermined
	msg := sprintf("%s: in_cluster encryption between brokers is not enabled", [input.address])
}

unknown contains msg if {
	applies
	client_undetermined
	msg := sprintf("%s: client_broker is only known after apply", [input.address])
}

unknown contains msg if {
	applies
	cluster_undetermined
	not block_undetermined
	msg := sprintf("%s: in_cluster is only known after apply", [input.address])
}
