package c5scan.aws.acm_wildcard

metadata := {
	"id": "aws.acm_wildcard",
	"title": "ACM certificates should not be wildcard certificates",
	"severity": "low",
}

applies if input.type == "aws_acm_certificate"

is_wildcard if startswith(input.after.domain_name, "*.")

has_domain_name if is_string(input.after.domain_name)

undetermined if input.after_unknown.domain_name == true

# This rule is a hint: it has no deny set, so it can never fail a scan
warn contains msg if {
	applies
	is_wildcard
	msg := sprintf("%s: wildcard certificates should generally not be used", [input.address])
}

unknown contains msg if {
	applies
	undetermined
	msg := sprintf("%s: domain_name is only known after apply", [input.address])
}

unknown contains msg if {
	applies
	not has_domain_name
	not undetermined
	msg := sprintf("%s: domain_name is not set", [input.address])
}
