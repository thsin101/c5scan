package c5scan.lib.tls_policies

# Allowlists of AWS TLS policies: TLS 1.2 or newer, with forward secrecy only.
# Derived from the protocol and cipher tables in the AWS docs on 2026-11-04.
# Update them when AWS releases new policies. An unlisted policy fails.

# https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
# https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html
#
# Not listed: policies with TLS_RSA_WITH_* ciphers, which have no forward secrecy,
# even if they only allow TLS 1.2 (for example ELBSecurityPolicy-TLS-1-2-2017-01
# and the ...-Ext1-... and ...-Ext2-... policies).
lb_policies := {
	"ELBSecurityPolicy-FS-1-2-2019-08",
	"ELBSecurityPolicy-FS-1-2-Res-2019-08",
	"ELBSecurityPolicy-FS-1-2-Res-2020-10",
	"ELBSecurityPolicy-TLS13-1-2-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-2023-04",
	"ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04",
	"ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07",
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP1-FIPS-2023-07",
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP2-FIPS-2023-07",
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP3-FIPS-2023-07",
	"ELBSecurityPolicy-TLS13-1-2-Res-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04",
	"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-3-2021-06",
	"ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04",
	"ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
	"ELBSecurityPolicy-TLS13-1-3-RFC9151-FIPS-2023-07",
}

# CloudFront Developer Guide: "Supported protocols and ciphers between viewers and CloudFront"
cloudfront_min_versions := {
	"TLSv1.2_2021",
	"TLSv1.2_2025",
	"TLSv1.3_2025",
}

# OpenSearch Developer Guide: "Domain endpoint options" (tls_security_policy).
# Policy-Min-TLS-1-2-2019-07 is not listed: it still offers ciphers without forward secrecy.
opensearch_policies := {"Policy-Min-TLS-1-2-PFS-2023-10"}

# CloudFront to origin (origin_ssl_protocols): protocols older than TLS 1.2
cloudfront_weak_origin_protocols := {"SSLv3", "TLSv1", "TLSv1.1"}

# API Gateway custom domains (security_policy): TLS 1.2 or newer.
# TLS_1_2 and every enhanced policy that starts with SecurityPolicy_TLS13_
# (TLS 1.3, some also TLS 1.2). TLS_1_0 and other names fail.
api_gateway_policy_allowed("TLS_1_2")

api_gateway_policy_allowed(policy) if startswith(policy, "SecurityPolicy_TLS13_")
