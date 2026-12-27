package c5scan.aws.launch_template_encryption

metadata := {
	"id": "aws.launch_template_encryption",
	"title": "Launch template EBS volumes must be encrypted",
	"severity": "high",
}

applies if input.type == "aws_launch_template"

# Servers in Auto Scaling groups get their volumes from the launch template,
# not from aws_instance. Only mappings with an ebs block are checked.
# The AWS provider plans encrypted as a string ("true", "false" or "").
encrypted(ebs) if ebs.encrypted == true

encrypted(ebs) if ebs.encrypted == "true"

# A volume from a snapshot inherits the snapshot's encryption: not visible in the plan
from_snapshot(ebs) if {
	is_string(ebs.snapshot_id)
	ebs.snapshot_id != ""
}

mapping_undetermined(i) if input.after_unknown.block_device_mappings[i] == true

mapping_undetermined(i) if input.after_unknown.block_device_mappings[i].ebs == true

mapping_undetermined(i) if input.after_unknown.block_device_mappings[i].ebs[0] == true

mapping_undetermined(i) if input.after_unknown.block_device_mappings[i].ebs[0].encrypted == true

deny contains msg if {
	applies
	some i, mapping in input.after.block_device_mappings
	some ebs in mapping.ebs
	not encrypted(ebs)
	not from_snapshot(ebs)
	not mapping_undetermined(i)
	msg := sprintf("%s: block_device_mappings[%d] (%v) is not encrypted", [input.address, i, mapping.device_name])
}

unknown contains msg if {
	applies
	some i, mapping in input.after.block_device_mappings
	some ebs in mapping.ebs
	not encrypted(ebs)
	from_snapshot(ebs)
	msg := sprintf(
		"%s: block_device_mappings[%d] (%v) inherits encryption from its snapshot",
		[input.address, i, mapping.device_name],
	)
}

unknown contains msg if {
	applies
	some i, mapping in input.after.block_device_mappings
	mapping_undetermined(i)
	msg := sprintf(
		"%s: encryption of block_device_mappings[%d] (%v) is only known after apply",
		[input.address, i, mapping.device_name],
	)
}

unknown contains msg if {
	applies
	input.after_unknown.block_device_mappings == true
	msg := sprintf("%s: block_device_mappings is only known after apply", [input.address])
}
