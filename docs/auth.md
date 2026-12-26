# Credentials

Set the variable named by api_key_env to one API token or OAuth access token. Use the provider's own account and restrict access to the resources being inspected. Keep tokens, service account files, CLI profiles and helper configuration outside Git.

For renewable OAuth, service accounts or a secret manager, set MAILOPS_AUTH_HELPERS in the operator environment to a JSON object like this. Replace the paths with your installed programs. Leave the corresponding direct token variables unset.

```json
{
  "GMAIL_ACCESS_TOKEN": {
    "provider": "gmail",
    "argv": ["/usr/bin/gcloud", "auth", "application-default", "print-access-token"]
  },
  "MICROSOFT365_ACCESS_TOKEN": {
    "provider": "microsoft365",
    "argv": ["/usr/bin/az", "account", "get-access-token", "--resource-type", "ms-graph", "--query", "accessToken", "--output", "tsv"]
  }
}
```

Keys match api_key_env. Each entry must match the provider type and the exact base_url value, including its absence. The executable must be absolute and print one token on stdout. It runs directly without a shell, with stdin closed and working directory /. Helpers inherit the operator environment. Trust the executable and use a dedicated profile. Never put secrets in arguments. For custom tooling supply a wrapper that limits runtime and selects the intended account explicitly.

MailOps requests a fresh token from the helper when opening a client. Offline validation never runs helpers. Sign in interactively first using the appropriate vendor CLI. Google application default credentials support OAuth via gcloud auth application-default login with your own OAuth client and required scopes. For Workspace service accounts use a credential broker with administrator-approved domain-wide delegation and an explicit subject. For Microsoft device authorization use az login --use-device-code with the intended tenant, where allowed. The application must have the required Graph permissions. For unattended use configure the broker with a workload identity or service principal.

The helper owns sign-in, refresh and protected storage. MailOps never needs a refresh token. If a token expires mid-operation, inspect status, resolve any uncertain writes and review a new plan. No automatic retry of writes. Only supply credentials to trusted configurations.

- https://cloud.google.com/sdk/gcloud/reference/auth/application-default/print-access-token
- https://developers.google.com/identity/protocols/oauth2/service-account
- https://learn.microsoft.com/en-us/cli/azure/authenticate-azure-cli-interactively

## Transactional credentials

Postmark uses the account token, never the server token. Supply POSTMARK_ACCOUNT_TOKEN or a custom api_key_env, including through the existing helper interface with provider postmark. Account privileges can exceed MailOps' read operations. See docs/postmark.md.

SES requires an explicit region. It uses AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and optional AWS_SESSION_TOKEN or local shared AWS profiles. An explicit profile takes precedence. Do not configure api_key_env, base_url or a MailOps helper for SES. See docs/ses.md for selection, unsupported role and SSO flows, and minimal IAM. Offline validation, providers and doctor --offline never load AWS credentials.
