# Security and Code Quality Scanning

This repository uses open-source scanners in GitHub Actions. The workflows are designed for Java 17 and the multi-module Maven reactor.

A clean scan is evidence from the configured checks, not proof that the application is vulnerability-free. Review findings, false positives, and coverage gaps before treating a pull request as ready to merge.

## Automated workflows

| Workflow | Tools | Purpose |
|---|---|---|
| `.github/workflows/maven-ci.yml` | Maven, tests | Build and test the application |
| `.github/workflows/security-scan.yml` | Semgrep, Gitleaks, CodeQL | Static application security testing and secret detection |
| `.github/workflows/java-code-quality.yml` | Checkstyle, PMD, SpotBugs, Reviewdog | Java style, maintainability, bug patterns, and PR annotations |
| `.github/workflows/dependency-audit.yml` | OWASP Dependency-Check, OSV-Scanner | Known vulnerabilities in open-source dependencies |
| Dependabot | Maven, GitHub Actions | Dependency update pull requests |

All workflows run on pull requests targeting `development` or `main`; the security, quality, and dependency workflows also run on pushes to `development`.

## Java code quality

The Java code-quality workflow generates reports using:

- **Checkstyle 3.6.0** for Java style and convention findings.
- **PMD 3.28.0** for maintainability, complexity, and common coding issues.
- **SpotBugs 4.10.5.0** for likely defects and suspicious bytecode patterns.
- **Reviewdog v0.21.3** to publish Checkstyle findings as GitHub pull-request checks.

The initial configuration is report-oriented: Checkstyle, PMD, and SpotBugs findings are uploaded as workflow artifacts, and Checkstyle findings are annotated on pull requests. This avoids unexpectedly blocking the existing codebase before its baseline has been reviewed. Maven compilation or scanner execution errors still fail the job. After reviewing and fixing the baseline, the team can enable strict violation thresholds in a separate change.

## Dependency vulnerability scanning

### OWASP Dependency-Check

The workflow runs the Maven aggregate scan across the multi-module project using Dependency-Check Maven plugin 12.1.0 and fails on findings with CVSS 7.0 or higher. The initial vulnerability database download can take several minutes.

An NVD API key is optional but recommended to improve feed access and reduce rate-limit delays. If used, add it as a GitHub Actions repository secret named `NVD_API_KEY`. Never commit or paste the key into source files, issues, pull requests, or chat.

### OSV-Scanner

OSV-Scanner scans the repository's dependency manifests against the OSV vulnerability database. Its JSON report is uploaded as a workflow artifact.

## Existing security controls

The existing security workflow continues to run:

- **Semgrep CLI** with Java and OWASP Top 10 rules, with SARIF uploaded to GitHub code scanning.
- **Gitleaks** against repository history.
- **CodeQL** for Java/Kotlin static analysis.

Dependabot remains configured for the root Maven project, each service module, and GitHub Actions. Its version-update PR target is `development`; GitHub security-update behavior follows the repository's default-branch configuration.

## Pull-request review

Reviewdog is a deterministic linter-result publisher, not an AI reviewer. It posts Checkstyle findings to GitHub pull-request checks using the workflow's `GITHUB_TOKEN`; no separate paid account or API token is required.

## Container scanning

Trivy is not enabled in this change because this tooling integration is scoped to the current Maven project and does not yet establish a container-image build/publish workflow. Add image scanning when the repository's image build process and image tags are defined, so scans can target the exact artifacts intended for deployment.

## Penetration testing

These CI workflows do not perform a live penetration test. Runtime testing requires an identified staging deployment, written authorization for the target and scope, a non-production dataset, rate limits, and a rollback contact. Do not run active tests against production or systems outside the approved scope.

A dependency scan or static-analysis result is not a substitute for a full security assessment.
