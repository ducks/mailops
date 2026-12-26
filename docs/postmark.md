# Postmark

Experimental, fixture-tested account inspection. An account owner or admin can obtain the account token from the account's API Tokens tab. Server tokens are for a different API scope. Supply the account credential through POSTMARK_ACCOUNT_TOKEN or the configured environment reference. A token may authorize destructive changes in other tools. MailOps restricts requests to GET on the domains and senders collections and numeric detail paths. No verification, key rotation, message, template or server operations are available.

```toml
version = 1

[providers.production]
type = "postmark"
api_key_env = "POSTMARK_PRODUCTION_ACCOUNT_TOKEN"

[providers.staging]
type = "postmark"
api_key_env = "POSTMARK_STAGING_ACCOUNT_TOKEN"
```

The default is POSTMARK_ACCOUNT_TOKEN when omitted. See docs/auth.md for helpers. The client sends X-Postmark-Account-Token to https://api.postmarkapp.com only. Redirects and alternate endpoints are refused. Keep accounts and environments separate.

## First run

In a private directory with the production variable available, inspect before importing.

```sh
mailops senders list --provider postmark --api-key-env POSTMARK_PRODUCTION_ACCOUNT_TOKEN
mailops import --provider postmark --account production --api-key-env POSTMARK_PRODUCTION_ACCOUNT_TOKEN
mailops senders list --provider production --json
mailops senders show receipts.example.org --provider production
mailops drift
mailops doctor --provider production --check sender.dkim,dns.dkim,sender.return_path_dns
```

An individual signature is a separate email identity. Confirmed maps to verified, false to unverified. Its address supplies the associated domain. Domain-wide authorization does not enumerate individual signatures. A signature does not verify its domain. There is no general domain verification flag in this inventory.

**DKIMVerified can remain true after the DNS record has been removed.** MailOps labels that state previously_verified. WeakDKIM and pending rotation are independent evidence. Only DKIMHost supplies an active selector. Pending and revoked records cannot establish current signing. Deprecated SPF flags are ignored. Use dns.spf for a current DNS observation.

ReturnPathDomainVerified reports whether Postmark verified the custom return path. False means unverified and may require further setup. ReturnPathDomainCNAMEValue supplies the expected alias target. An explicit null or empty custom domain denotes the default. An omitted field leaves configuration unknown. Missing evidence cannot satisfy an explicit requirement.

## Requests and troubleshooting

MailOps pages GET /domains and GET /senders with count 500 and the actual offset. It checks TotalCount, unique IDs and subjects, and stops on incomplete or changing pages. GET /domains/{id} supplies missing DKIM host and return path details. GET /senders/{id} fills missing confirmation. Personal notes, display names, verification text and message history are excluded. Filters still require a complete account read.

For 401 or 403 check token type, account access and the selected variable. For 422 check the API operation and retry with a fresh inventory. For 429 and selected 5xx responses MailOps retries at most twice with backoff and honors Retry-After up to ten seconds. Longer waits stop the run. There is no assumed fixed requests-per-second quota. Allow time for per-domain calls when setting the Doctor deadline. A failed detail read invalidates the entire comparison.

## Official references

- https://postmarkapp.com/developer/api/overview
- https://postmarkapp.com/developer/api/domains-api
- https://postmarkapp.com/developer/api/signatures-api
