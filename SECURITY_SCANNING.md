# Security Scanning Setup

This repository separates scanners that can run in GitHub Actions from services that require an external account or a controlled runtime target.

## Existing repository checks

The existing security workflow runs Semgrep, Gitleaks, and CodeQL. Maven CI runs the project verification suite with Redis available for integration tests. Dependabot version updates are configured for the root Maven project, each service module, and GitHub Actions.

A successful static-analysis run is not proof that the application is free of vulnerabilities.

## SonarQube

The workflow is in `.github/workflows/sonarqube.yml`. It runs only when the repository Actions variable `SONAR_ENABLED` is set to `true`.

Configure these repository settings:

- Secret `SONAR_TOKEN`: a project-scoped SonarQube analysis token.
- Secret `SONAR_HOST_URL`: the HTTPS URL of the SonarQube server.
- Variable `SONAR_PROJECT_KEY`: the exact project key created in SonarQube.
- Variable `SONAR_ENABLED`: `true` to enable the workflow.

The SonarQube project must be created and the repository imported before enabling the workflow. Pull-request analysis and decoration depend on the SonarQube edition and server configuration.

## Snyk

The workflow is in `.github/workflows/snyk.yml`. It runs only when the repository Actions variable `SNYK_ENABLED` is set to `true`.

Configure:

- Secret `SNYK_TOKEN`: a Snyk service-account or API token with access to the intended organization.
- Variable `SNYK_ENABLED`: `true` to enable the workflow.

The workflow builds the Maven reactor and scans the aggregate project for high-or-critical open-source dependency vulnerabilities. Findings are uploaded as SARIF when GitHub code scanning is available. The scan fails the job when vulnerabilities meet the configured threshold or when the scanner itself fails.

Do not put tokens in workflow files, commit them, or paste them into pull requests or chat.

## CodeRabbit

The repository-level review preferences are in `.coderabbit.yaml`. To activate automated reviews, install and authorize the CodeRabbit GitHub App for this repository and ensure it has permission to read pull requests and post review comments. The configuration file alone does not install or activate the App.

## Semgrep

The existing `.github/workflows/security-scan.yml` runs Semgrep CLI rules for Java and OWASP Top 10 and publishes SARIF to GitHub code scanning. The connected Semgrep hosted-platform organization currently does not have the plan entitlement needed for project inventory and hosted findings APIs; hosted Semgrep platform results therefore remain unverified.

## Penetration testing

No live penetration test is run by this repository workflow. Before runtime testing, identify a staging deployment that you own or are authorized to assess, confirm the target scope in writing, and use a non-production dataset. Do not run active tests against production, public third-party systems, or infrastructure outside the approved scope.

A passive baseline scan is not a substitute for a complete penetration test. Any active testing requires a separately approved test plan, rate limits, a rollback contact, and a maintenance window.
