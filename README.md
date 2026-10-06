# c5scan

**Compliance checks for BSI C5, right in your CI pipeline.**

c5scan scans infrastructure-as-code (Terraform plans, Kubernetes manifests) and maps the findings to the criteria of **BSI C5**. Instead of a flat list of misconfigurations, you get a per-criterion report: which criteria are met, which are violated, and which still need manual evidence.

> ⚠️ **Status: early development.** Nothing here is usable yet. Follow the roadmap below to see what is being built.

## Why

Existing scanners such as Checkov or Trivy check technical best practices. Teams preparing for a C5 attestation still have to translate those results into the criteria their auditors actually ask about, and figure out which requirements can be checked automatically at all.

c5scan closes that gap:

- **Criterion-centric results:** findings are grouped by C5/EUCS criterion, not by resource.
- **Honest coverage:** every criterion states whether it is fully, partially or not automatable, and lists the manual evidence still required.
- **Built for pipelines:** SARIF output and a GitHub Action, so findings show up directly in pull requests.


## Disclaimer

c5scan supports the preparation of audits. It does **not** replace a C5 attestation and a clean scan does not mean an environment is compliant. Criterion IDs refer to the BSI C5 catalogue; criterion texts are not reproduced in this repository.

## License

[Apache License 2.0](LICENSE)
