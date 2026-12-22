# addy.io

Set ADDYIO_API_KEY to a dedicated API token in the environment. Use a private directory. For a self-hosted installation append --base-url https://mail.example.org to import. The default is https://app.addy.io.

    mailops import --provider addyio
    mailops validate
    mailops plan
    mailops manage hello@example.org
    # Edit the alias in mailops.toml
    mailops plan --out review.plan
    mailops apply review.plan --yes
    mailops drift

Review the plan before approval. Only existing, explicitly managed aliases can change. Description (200 characters), active state and one to ten active verified recipients are supported. Disable uses DELETE on active-aliases only. Description and recipient changes have separate journal entries. A partial apply can leave one complete. Check status and follow docs/operations.md for recovery.

Empty recipient lists inherit defaults and cannot be round-tripped. Import warns and skips those addresses. An empty list in inventory means no explicit attachments. Domain defaults and catch-all flags are read-only assertions. Recipient verification also requires activity. No alias creation (account settings can append random characters), deletion, activity history or changes to domain settings. Account rules and family settings can affect effective delivery. Full inventory is read before and after each write. On HTTP 429 wait for the provider limit to reset before a new review.

API evidence and reference

- https://app.addy.io/docs/
- https://github.com/anonaddy/anonaddy/blob/master/routes/api.php
- https://github.com/anonaddy/anonaddy/tree/master/app/Http/Controllers/Api
- https://github.com/anonaddy/anonaddy/tree/master/app/Http/Requests
