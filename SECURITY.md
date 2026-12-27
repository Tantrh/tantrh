# Security Policy (Tantrh/tantrh)

* **Author:** Sarvex ☠ Jatasra (@sarvex)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

## Report Vulnerabilities

Do not open public issues for security vulnerabilities.
Send reports to `security@tantrh.com` or use GitHub Security Advisories for the affected repository.

## Verified Controls Today (`v0.0.1`)

* SSH-signed commits on `main` verified against `.srx/allowed_signers`.
* Developer Certificate of Origin (`DCO`) 1.1 `Signed-off-by:` trailer required.
* Strict static CSP (`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'none'`).
* RFC 9116 disclosure file served at `/.well-known/security.txt`.
* No SOC 2 or ISO 27001 attestation is claimed at `v0.0.1`.
