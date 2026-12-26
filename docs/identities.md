# Inspect hosted identities

These experimental adapters support inspection, audit, import, plan and drift. They never create, edit, send, disable or delete resources. Tests use synthetic HTTP responses. Verify coverage against your provider dashboard before relying on a clean report.

Work in an empty private directory. Configure one credential as described in docs/auth.md and choose one import command below. Use --config to give each export its own file. Review all addresses and descriptions before committing to a private repository.

    mailops import --provider fastmail
    mailops import --provider google-workspace
    mailops import --provider gmail
    mailops import --provider microsoft365
    mailops import --provider proton --base-url https://scim.proton.me/TENANT_ID/v2

Then inspect the exported configuration.

    mailops validate
    mailops identities list
    mailops audit --details
    mailops plan
    mailops drift --json

Use --domain or --alias on import to select identities by their address. Filters run locally. Account-wide inspections and saved plans can still include unselected data. Read-only identity assertions are grouped by account. For example, a masked address can look like this.

```toml
version = 1

[providers.personal]
type = "fastmail"
api_key_env = "FASTMAIL_API_TOKEN"

[[identities.personal]]
kind = "masked_email"
address = "shop@example.org"
state = "enabled"
description = "Shopping"
```

The key is account, kind and address. A changed or missing declaration on the provider produces a conflict and drift exit code 4. Changes to opaque IDs alone are outside identity comparison. Extra remote identities do not imply drift. Use identities list to find additions. Removing an assertion releases the check. Manage and unmanage apply to alias and domain bindings only. Active account status is separate from delivery verification.

## Fastmail

Use a Fastmail API token with JMAP core and Masked Email access. The masked scope also grants write privileges, so protect this token even during inspection. MailOps reads /jmap/session and calls MaskedEmail/get on the same origin. The session must expose one eligible account or identify the primary one. The four states are pending, enabled, disabled and deleted. Pending addresses can expire, disabled addresses deliver to trash and deleted addresses bounce. Creation and state changes are outside this adapter.

https://www.fastmail.com/dev/

## Google Workspace

Use the Admin SDK Directory API with the https://www.googleapis.com/auth/admin.directory.user.readonly scope and a principal authorized to read users for the customer. The users.list request uses my_customer and a partial response. Primary addresses are mailbox references. User aliases and non-editable aliases map to those addresses. Assigned aliases are represented as enabled even if their owner is suspended. A directory_user assertion tracks suspension separately. Groups, Gmail licensing, domain verification and delivery rules are excluded.

https://developers.google.com/workspace/admin/directory/reference/rest/v1/users/list
https://developers.google.com/workspace/admin/directory/reference/rest/v1/users

## Gmail

Enable the Gmail API and obtain OAuth consent for https://www.googleapis.com/auth/gmail.settings.basic. This scope can also modify settings. The adapter reads me/settings only. It requests send-as addresses, verification and default flags, forwarding destinations, automatic forwarding disposition and filter forwarding addresses. It omits signatures, SMTP credentials, messages and filter conditions. A send_as identity describes the From address. A forwarding_destination may be verified without being in use. The auto_forward record holds the active destination, if any, plus a sorted list of filter targets. Changing filter conditions alone will not cause drift.

https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.settings.sendAs/list
https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.settings.forwardingAddresses/list
https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.settings/getAutoForwarding
https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.settings.filters/list

## Microsoft 365

Use a Microsoft Graph access token for the intended organization with User.Read.All and administrator consent. Graph /v1.0/users returns accountEnabled and proxyAddresses. Uppercase SMTP identifies the primary address and lowercase smtp identifies secondary assignments. Users without SMTP addresses, non-SMTP proxies, groups and Exchange transport rules are excluded. As with Workspace, an assigned alias does not establish active delivery. MailOps accepts pagination links only for the configured origin and users endpoint.

https://learn.microsoft.com/en-us/graph/api/user-list
https://learn.microsoft.com/en-us/graph/api/resources/user

## Proton

Use the tenant URL and bearer token from the organization's SSO and SCIM provisioning settings. A provisioning token can have broad permissions. The adapter uses only GET /Users with one-based pagination. It compares userName and active. These records describe provisioning. They cannot establish mailbox availability or forwarding. For a personal Proton login linked to SimpleLogin, continue using the simplelogin provider and its API key. Native personal Proton Mail addresses are outside the SCIM inventory.

https://proton.me/support/scim-provisioning-api
https://proton.me/support/link-simplelogin-account-proton-account

## Outbound sender identities

A directory user, mailbox assignment or Gmail send-as entry remains a hosted identity. Amazon SES and Postmark publish explicit sender domains and addresses separately. Use `mailops senders list` and [[senders.ACCOUNT]] for those assertions. Both collections can describe the same textual address under separate accounts without claiming ownership. See docs/transactional.md.
