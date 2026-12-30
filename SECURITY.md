# Security policy

BlindSpot is intended for defensive evaluation with synthetic or authorized normalized telemetry. The public deployment is demo-only by default. Do not submit confidential logs to a public deployment.

- Set a strong private audit token only for controlled imports; keep it server-side and rotate it if exposed.
- Run sensitive audits locally or behind dedicated access controls.
- Configure platform-level rate limits, request monitoring and deployment protection as appropriate.
- Do not store tokens, real logs or audit reports in Git.
- Review the restricted Sigma subset and rule evidence before operational use.
- Report security defects privately to the repository owner instead of sharing details publicly.

The software is provided as a portfolio prototype; it has not received independent security certification.
