package c5scan.aws.instance_block_device_encryption

metadata := {
	"id": "aws.instance_block_device_encryption",
	"title": "EC2 instance block devices must be encrypted",
	"severity": "high",
}

block_types := {"root_block_device", "ebs_block_device"}

applies if input.type == "aws_instance"

# True only if explicitly enabled: false, null and missing all fail
encrypted(device) if device.encrypted == true

# The whole block list is only known after apply, as when no block is configured
block_undetermined(block) if input.after_unknown[block] == true

device_undetermined(block, i) if input.after_unknown[block][i] == true

device_undetermined(block, i) if input.after_unknown[block][i].encrypted == true

has_root_device if count(input.after.root_block_device) > 0

deny contains msg if {
	applies
	some block in block_types
	some i, device in input.after[block]
	not encrypted(device)
	not device_undetermined(block, i)
	msg := sprintf("%s: %s[%d] is not encrypted", [input.address, block, i])
}

deny contains msg if {
	applies
	not has_root_device
	not block_undetermined("root_block_device")
	msg := sprintf("%s: no root_block_device with encryption is configured", [input.address])
}

unknown contains msg if {
	applies
	some block in block_types
	block_undetermined(block)
	msg := sprintf("%s: %s is only known after apply", [input.address, block])
}

unknown contains msg if {
	applies
	some block in block_types
	some i, device in input.after[block]
	not encrypted(device)
	device_undetermined(block, i)
	msg := sprintf("%s: encryption of %s[%d] is only known after apply", [input.address, block, i])
}
