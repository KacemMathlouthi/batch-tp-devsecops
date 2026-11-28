# tp-devsecops

DevSecOps labs, 2026–2027. One small FastAPI notes service (`app/`) that is scanned, fixed, piped, hardened and signed across four TPs.

| Folder | Contents |
|---|---|
| `app/` | FastAPI app, tests, hardened Dockerfile (distroless, non-root) |
| `tp1/` | SAST (Bandit) and SCA (Snyk): scans and report |
| `tp2/` | Security gates in GitHub Actions: SAST, SCA, DAST (OWASP ZAP) |
| `.github/workflows/ci.yml` | CI/CD: Gitleaks, IaC (Trivy + Checkov), tests, Bandit, Snyk, ZAP, Trivy gates; publish to GHCR with a Syft SBOM and a Cosign signature |
| `k8s/` | restricted namespace, deployment with secrets from a Kubernetes Secret, Falco custom rule |
| `tp3/` | Container hardening (Trivy), Kubernetes Secrets, runtime detection with Falco |
| `deploy/` | production manifests: hardened deployment pinned by digest, NetworkPolicy, SOPS-encrypted Secret |
| `policies/` | Kyverno ClusterPolicies (signature verification, pod hardening) and the Cosign public key |
| `tp4/` | Software supply chain: Gitleaks, SOPS/Age, IaC scanning, SBOM, Cosign, Kyverno |
| `docs/` | shared report template and fonts |

Each `tpN/compte-rendu/` holds the report (Typst source and PDF, in French).

Build a report:

```bash
typst compile --root . --font-path docs/fonts tp1/compte-rendu/main.typ
```
