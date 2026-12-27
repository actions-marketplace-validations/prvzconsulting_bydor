# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Email **support@prvzconsulting.com** with the subject "Bydor security", or use GitHub's private vulnerability reporting on this repository (Security tab → Report a vulnerability).

Include what you found, the version or commit, and steps to reproduce. We aim to acknowledge a report within 5 business days and will tell you what we plan to do and when. We will credit you in the fix notes if you want to be named.

## Supported versions

Security fixes go to the latest release (`v1`). Older tags are not patched.

## What is in scope

- The scanner (`src/`), the GitHub Action (`action.yml`, `dist/`) and the CLI.
- Ways a scan could send data it should not, write to a target, or reach private networks (see `--block-private-networks`).
- Findings that print a secret, ID, email, field value or prompt text.

Bydor is designed to be read-only: GET requests plus one fixed GraphQL-introspection POST, and it never sends prompts to AI endpoints or tests whether a key is live. It never clicks or submits anything on a scanned page, apart from a login form you give it. The two-account check, which runs only when you give it two sessions, retries with GET addresses the first user's own pages requested, and prints no value from either account. A report that shows otherwise is a bug we want to hear about.

## Known limits (not vulnerabilities)

- `--block-private-networks` is an application-level guard. For scans of untrusted URLs, also use a host with no route to internal networks.
- Findings are evidence for a human to review, not a legal or compliance certification.

## Using Bydor safely

Only scan sites you own or are authorised to test. Treat `--auth-state` and `--second-auth-state` files and credentials passed to the Action as secrets.
