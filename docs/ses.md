# Amazon SES v2

Experimental, tested with synthetic HTTP and profile fixtures only. MailOps calls ListEmailIdentities and GetEmailIdentity. It cannot send, start verification, change signing, modify MAIL FROM or inspect account sending statistics. The list operation uses POST with a JSON page request. The detail operation uses GET.

## Credentials and region

An SES identity belongs to a region. Give each region or credential source its own account label. Region is mandatory even when AWS_REGION or a profile specifies one. MailOps never scans regions.

```toml
version = 1

[providers.west]
type = "ses"
region = "us-west-2"
profile = "notifications-production"

[providers.east]
type = "ses"
region = "us-east-1"
```

With an explicit profile, MailOps reads that profile's static keys from the AWS shared config and credentials files. Otherwise a complete AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY pair takes precedence. Supply AWS_SESSION_TOKEN too for temporary credentials. A partial environment fails closed. With no environment keys the AWS profile parser uses AWS_PROFILE or default. Standard ~/.aws/config and ~/.aws/credentials paths and AWS_CONFIG_FILE and AWS_SHARED_CREDENTIALS_FILE overrides are supported. Never put keys in TOML. Validation needs no profiles or keys.

The adapter uses official AWS Rust profile parsing, credential types and SigV4 signing with the existing Rustls transport. There is no AWS CLI requirement. The adapter does not run credential_process, assume roles, sign into SSO, contact metadata services or refresh expiring credentials. For those workflows use your existing authorized broker to supply temporary environment credentials before invocation and omit profile. Role assumption permissions belong to that broker. Refresh expired sessions outside MailOps.

Endpoints are restricted to the regional HTTPS SES API hosts listed in the AWS General Reference and compiled into the adapter. Neither base_url nor api_key_env is a valid SES setting. SDK endpoint overrides, profile service URLs and redirects are ignored or refused. Check the supported region list in crates/mailops-provider/src/ses.rs if AWS adds a region.

## Minimal IAM

The following example covers all identities for a fictional account in one region. Replace the partition, region and account ID as appropriate. ListEmailIdentities has no resource-level scope. GetEmailIdentity supports identity ARNs. Grant detail access for every listed identity, even for filtered imports. A denied detail aborts the entire inventory.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect":"Allow","Action":"ses:ListEmailIdentities","Resource":"*"},
    {"Effect":"Allow","Action":"ses:GetEmailIdentity","Resource":"arn:aws:ses:us-west-2:123456789012:identity/*"}
  ]
}
```

## Inspect and compare

Start in a private directory with credentials for the intended account.

```sh
mailops senders list --provider ses --region us-west-2
mailops import --provider ses --region us-west-2 --account west
mailops import --merge --provider ses --region us-east-1 --account east
mailops senders show alerts.example.org --provider west
mailops plan
mailops drift --json
mailops doctor --provider west --check sender.dkim,dns.dkim,sender.return_path_dns --timeout 300
```

Supply --profile notifications-production to the first inspection and import if using the named profile above. Configured accounts retain region and profile in saved plans. MailOps cannot prove which AWS account is behind substituted credentials with these two operations. Use distinct, stable profiles and separate private roots for different trust boundaries.

One request per page of up to 1,000 identities plus one per identity, sequentially paced at one request per second. Budget at least one second per identity even with a domain filter. Each HTTP attempt times out after 30 seconds. Rate limits and selected server errors get up to two retries with backoff. A Retry-After longer than ten seconds stops the attempt. Doctor also limits the whole discovery to --timeout (30 seconds by default, maximum 300). Very large accounts may require senders list or drift instead. Wait before retrying throttled inventories. For authentication errors check clock, token expiry, region and both IAM permissions. A disappeared identity requires a fresh inventory.

## Reading the evidence

VerificationStatus, VerifiedForSendingStatus and SendingEnabled are separate observations. None proves production access, permission to send a particular message, recipient acceptance or delivery. An individual email identity may have a custom MAIL FROM. It carries no independent domain signing assertion. A verified domain does not create a row per possible address.

Provider-managed Easy DKIM selectors, externally managed selectors and replicated signing origins are reported when supplied. Replication includes the parent region when recognized. The current key size is distinct from a future rotation. Missing BYODKIM selectors are inconclusive for DNS. Doctor can follow returned CNAME chains to inspect the final public key. It cannot attest that a key matches an actual message.

Without MailFromAttributes the identity has no reported custom MAIL FROM override. For a custom domain MailOps reports its verification and MX failure behavior. The optional DNS check compares exactly one MX against the documented regional feedback endpoint at priority 10. This record is for bounces. It says nothing about hosted user mailboxes.

## Official references

- https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_ListEmailIdentities.html
- https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_GetEmailIdentity.html
- https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_DkimAttributes.html
- https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_MailFromAttributes.html
- https://docs.aws.amazon.com/service-authorization/latest/reference/list_sesv2.html
- https://docs.aws.amazon.com/general/latest/gr/ses.html
- https://docs.aws.amazon.com/ses/latest/dg/quotas.html
- https://docs.aws.amazon.com/ses/latest/dg/mail-from.html
- https://docs.aws.amazon.com/sdk-for-rust/
