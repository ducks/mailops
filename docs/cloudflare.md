# Cloudflare Email Routing

Use a token with read permissions for the zone, its routing rules and the owning account’s destination addresses. Set CLOUDFLARE_API_TOKEN in the environment. Supply the complete zone endpoint with your 32-character zone ID. Use a private working directory.

    mailops import --provider cloudflare --base-url https://api.cloudflare.com/client/v4/zones/0123456789abcdef0123456789abcdef
    mailops validate
    mailops plan
    mailops drift

One zone per provider entry. Import discovers the account from zone details. The destination list is account-wide, so use --domain example.org to restrict exported mailboxes to references. The zone status indicates Cloudflare activation only. Verify DNS and Email Routing service status independently.

Direct literal To rules with one forward destination map to aliases. The description is the rule name. Catch-all means enabled forwarding, so a default drop rule is shown as false. Worker rules, named drops, subdomain addresses, duplicate or complex rules fail inspection to prevent incomplete inventory. Priority and rule source are outside the model. Read-only differences block apply. No routes or addresses are created, updated or deleted.

API references

- https://developers.cloudflare.com/api/resources/zones/methods/get/
- https://developers.cloudflare.com/api/email-routing/addresses/methods/list/
- https://developers.cloudflare.com/api/email-routing/rules/catch-all/methods/get/
- https://github.com/cloudflare/cloudflare-python/blob/main/src/cloudflare/resources/email_routing/rules/rules.py
