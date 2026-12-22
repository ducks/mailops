# Security policy

MailOps handles sensitive email identities and routing. Report unintended changes, credential exposure, unsafe handling of plans and state, and failures in ownership checks privately.

## How to reach the maintainers

Check https://github.com/ducks/mailops/security/advisories for a **Report a vulnerability** button. If available, use it to send a private report. If the option is unavailable, open a public issue titled **Request for a private security contact**. Include only a safe way to reach you or ask the maintainer to provide a private channel. Wait for a private channel before sharing any details.

In private, include the MailOps version or commit, platform, affected provider, observed impact and minimal reproduction using synthetic addresses. Never send credentials, live account inventories, raw HTTP headers, message contents, plans, state or backups. Redact account names, custom URLs and local paths. Coordinate disclosure with the maintainers.

## Scope and response

Development focuses on main and the latest release. Earlier builds have no guaranteed backports. The maintainers will assess the impact, reproduce using offline fixtures where possible and coordinate a fix and advisory. This volunteer project offers no response-time guarantee.

If you suspect a live incident, pause automated applies. Revoke any exposed credentials at the provider. Independently review forwarding destinations, aliases and catch-all settings. Keep incident records private. A local state restore cannot reverse changes at the provider.
