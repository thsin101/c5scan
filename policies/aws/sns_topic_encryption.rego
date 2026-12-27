package c5scan.aws.sns_topic_encryption

metadata := {
	"id": "aws.sns_topic_encryption",
	"title": "SNS topics must use server-side encryption",
	"severity": "medium",
}

applies if input.type == "aws_sns_topic"

# SNS encrypts messages at rest only when a KMS key is set.
# Any non-empty key ID, ARN or alias counts, including the AWS managed alias/aws/sns.
enabled if {
	is_string(input.after.kms_master_key_id)
	input.after.kms_master_key_id != ""
}

# Often a key created in the same run: then the value is only known after apply
undetermined if input.after_unknown.kms_master_key_id == true

deny contains msg if {
	applies
	not enabled
	not undetermined
	msg := sprintf("%s: server-side encryption is not enabled (kms_master_key_id is not set)", [input.address])
}

unknown contains msg if {
	applies
	undetermined
	msg := sprintf("%s: kms_master_key_id is only known after apply", [input.address])
}
