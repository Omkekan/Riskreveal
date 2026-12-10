# Security Policy

RiskReveal is a security tool that holds credentials and can reach into networks. We take
vulnerabilities in it seriously.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately using **GitHub's private vulnerability reporting**: open the repository's
**Security** tab and choose **Report a vulnerability**.

Please include:

- what the issue is and which component it affects,
- steps or a proof of concept to reproduce it (against your own test instance),
- the impact you believe it has,
- the commit or version you tested.

You can expect:

- an acknowledgement within **5 business days**,
- an assessment and a plan or fix timeline once we have reproduced it,
- credit in the changelog if you want it, once a fix is released.

Please give us a reasonable chance to fix the issue before disclosing it publicly.

## Supported versions

RiskReveal is pre-release. Only the latest commit of `main` and `dev` receives security
fixes.

## Scope

In scope: authentication and session handling, authorization (access to another user's
data), scan target validation and scope enforcement, handling of credentials and secrets,
injection of any kind, unsafe handling of scan output or threat feeds, and dependency
vulnerabilities that are reachable in our code.

Out of scope: findings that need physical access or an already-compromised host, denial of
service by sheer traffic volume, missing hardening on a deployment you configured
yourself, and reports from automated scanners without a demonstrated impact.

## Testing guidelines

Test only against your own instance. Do not access, modify or delete other people's data,
and do not scan systems without explicit, prior written authorization from their owner.

## Hardening notes for operators

- Set strong, unique values for `JWT_SECRET_KEY`, `FERNET_KEY` and the database password.
- Run with `ENVIRONMENT=production`, which disables API docs and enables stricter checks.
- Keep PostgreSQL and Redis off the public internet; require authentication and TLS.
- Close registration (`REGISTRATION_ENABLED=false`) unless you intend to allow signups.
- Keep the scan allowlist as narrow as possible.
