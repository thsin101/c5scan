# c5scan

[![ci](https://github.com/thsin101/c5scan/actions/workflows/ci.yml/badge.svg)](https://github.com/thsin101/c5scan/actions/workflows/ci.yml)

**Compliance checks for BSI C5.**

c5scan scans Terraform plans and maps the findings to the criteria of **BSI C5**. Each finding shows the criterion it belongs to.

> ✅ **Status: v1.0, complete for its defined scope.** The CLI scans Terraform plans for the AWS provider against the C5:2026 criteria CRY-04 and CRY-05 with 27 rules.

## Usage

```sh
terraform plan -out=plan.bin
terraform show -json plan.bin > plan.json
go run ./cmd/c5scan plan.json
```

```text
WARN     CRY-04 (related) aws.acm_wildcard                      aws_acm_certificate.wildcard
FAIL     CRY-05           aws.ebs_encryption                    aws_ebs_volume.data
PASS     CRY-04           aws.lb_listener_https                 aws_lb_listener.https_old_policy
FAIL     CRY-04 (related) aws.lb_listener_tls_policy            aws_lb_listener.https_old_policy
```

| Status | Meaning | Fails the scan (exit 1) |
|---|---|---|
| `PASS` | The plan explicitly sets a compliant value. | No |
| `FAIL` | The value is non-compliant, null or missing. | Yes |
| `UNKNOWN` | The value is only known after apply, so check it manually. | No |
| `WARN` | A hint that needs a human decision. | No |

Exit code 2 means the scan itself failed.

Many optional AWS settings are only known after apply when you omit them. Those report `UNKNOWN` and don't fail the scan, so a passing exit code doesn't prove a setting is enabled. Set values explicitly to get a definite result.

## Rules

Mappings refer to BSI C5:2026 v1.1.0 and are kept in [mappings/c5_2026.yaml](mappings/c5_2026.yaml).

| Rule | Resource | Checks | C5 | Basis | Severity |
|---|---|---|---|---|---|
| `aws.rds_encryption` | `aws_db_instance` | `storage_encrypted` | CRY-05 | Customer criterion | High |
| `aws.rds_cluster_encryption` | `aws_rds_cluster` | `storage_encrypted` | CRY-05 | Customer criterion | High |
| `aws.ebs_encryption` | `aws_ebs_volume` | `encrypted` | CRY-05 | Customer criterion | High |
| `aws.instance_block_device_encryption` | `aws_instance` | `encrypted` on root and EBS block devices | CRY-05 | Customer criterion | High |
| `aws.efs_encryption` | `aws_efs_file_system` | `encrypted` | CRY-05 | Customer criterion | High |
| `aws.elasticache_at_rest_encryption` | `aws_elasticache_replication_group` | `at_rest_encryption_enabled` | CRY-05 | Customer criterion | High |
| `aws.launch_template_encryption` | `aws_launch_template` | `encrypted` on EBS block device mappings | CRY-05 | Customer criterion | High |
| `aws.ebs_encryption_by_default` | `aws_ebs_encryption_by_default` | `enabled` | CRY-05 | Customer criterion | Medium |
| `aws.docdb_encryption` | `aws_docdb_cluster` | `storage_encrypted` | CRY-05 | Customer criterion | High |
| `aws.neptune_encryption` | `aws_neptune_cluster` | `storage_encrypted` | CRY-05 | Customer criterion | High |
| `aws.redshift_encryption` | `aws_redshift_cluster` | `encrypted` | CRY-05 | Customer criterion | High |
| `aws.opensearch_at_rest_encryption` | `aws_opensearch_domain` | `encrypt_at_rest.enabled` | CRY-05 | Customer criterion | High |
| `aws.kinesis_stream_encryption` | `aws_kinesis_stream` | `encryption_type` is `KMS` | CRY-05 | Customer criterion | High |
| `aws.sns_topic_encryption` | `aws_sns_topic` | `kms_master_key_id` is set | CRY-05 | Customer criterion | Medium |
| `aws.lb_listener_https` | `aws_lb_listener`, `aws_alb_listener` | HTTP listeners redirect to HTTPS | CRY-04 | Customer criterion | High |
| `aws.cloudfront_https` | `aws_cloudfront_distribution` | `viewer_protocol_policy` is not `allow-all` | CRY-04 | Customer criterion | High |
| `aws.elasticache_transit_encryption` | `aws_elasticache_replication_group` | `transit_encryption_enabled` | CRY-04 | Customer criterion | High |
| `aws.opensearch_https` | `aws_opensearch_domain` | HTTPS and node-to-node encryption | CRY-04 | Customer criterion | High |
| `aws.elb_classic_https` | `aws_elb` | No listener accepts plain HTTP | CRY-04 | Customer criterion | High |
| `aws.cloudfront_origin_https` | `aws_cloudfront_distribution` | Custom origins use `https-only` or `match-viewer` | CRY-04 | Customer criterion | High |
| `aws.msk_transit_encryption` | `aws_msk_cluster` | `client_broker` is `TLS` and `in_cluster` is not `false` | CRY-04 | Customer criterion | High |
| `aws.lb_listener_tls_policy` | `aws_lb_listener`, `aws_alb_listener` | `ssl_policy` is on the allowlist | CRY-04 | Related to | Medium |
| `aws.cloudfront_tls_version` | `aws_cloudfront_distribution` | Minimum TLS version is `TLSv1.2_2021` or newer | CRY-04 | Related to | Medium |
| `aws.cloudfront_origin_tls_version` | `aws_cloudfront_distribution` | `origin_ssl_protocols` has nothing older than `TLSv1.2` | CRY-04 | Related to | Medium |
| `aws.opensearch_tls_policy` | `aws_opensearch_domain` | `tls_security_policy` is on the allowlist | CRY-04 | Related to | Medium |
| `aws.api_gateway_tls_policy` | `aws_api_gateway_domain_name` | `security_policy` is `TLS_1_2` or a `SecurityPolicy_TLS13_*` policy | CRY-04 | Related to | Medium |
| `aws.acm_wildcard` | `aws_acm_certificate` | `domain_name` is not a wildcard (warning only) | CRY-04 | Related to | Low |

"Customer criterion" means the check follows from the criterion's *Korrespondierende Kriterien für Kunden*. "Related to" means it comes from the criterion's supplementary information (TLS configuration, forward secrecy, wildcard certificates), which the catalogue attaches to the provider criteria. Those results appear as `CRY-04 (related)`.

C5 asks for encryption according to the protection needs of the data. c5scan doesn't know those needs and applies the same checks to every resource.

The TLS allowlists are in [policies/lib/tls_policies.rego](policies/lib/tls_policies.rego). They contain policies with TLS 1.2 or newer and forward secrecy only. A policy AWS releases later fails until it is added.

### Behavior to be aware of

- **S3 and DynamoDB:** these aren't flagged for missing encryption at rest, because AWS encrypts both by default.
- **CloudFront default certificate:** a distribution using `cloudfront_default_certificate` fails `aws.cloudfront_tls_version`, because it reports `TLSv1` as its minimum version.
- **EC2 block devices:** an instance that doesn't declare its block devices reports `UNKNOWN`, because the AMI decides them.
- **Non-HTTP listeners:** `aws.lb_listener_https` only checks `HTTP` listeners, so plaintext `TCP` or `UDP` listeners aren't flagged.
- **Wildcard certificates:** `aws.acm_wildcard` checks `domain_name` only, not `subject_alternative_names`.

## Verify a release

Every release includes `checksums.txt`, a Sigstore bundle that signs it (`checksums.txt.sigstore.json`), and an SPDX SBOM for each archive (`<archive>.sbom.json`). The signature is created keylessly by the release workflow, so you can check that a download was built by this repository's GitHub Actions.

With [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) v3, download the files from the release and run:

```sh
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/thsin101/c5scan/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --check --ignore-missing checksums.txt
```

The first command checks the signature on `checksums.txt`, and the second checks your downloaded archives against it.

## Disclaimer

c5scan supports the preparation of audits. It does **not** replace a C5 attestation and a clean scan does not mean an environment is compliant. Criterion IDs refer to the BSI C5 catalogue; criterion texts are not reproduced in this repository.

## License

[Apache License 2.0](LICENSE)
