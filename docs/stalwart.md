# Stalwart

Use a dedicated bearer token in STALWART_API_TOKEN on a server supporting urn:stalwart:jmap. Grant only sysDomainQuery, sysDomainGet, sysAccountQuery and sysAccountGet. Account read permissions can be sensitive. Use a private directory and restrict tenant scope where available.

    mailops import --provider stalwart --base-url https://mail.example.org
    mailops validate
    mailops plan
    mailops drift

Supply the server root. MailOps posts only x:Domain/query, x:Domain/get, x:Account/query and x:Account/get to /jmap/. No legacy REST fallback. Projected fields exclude credentials and message data. Pagination requires stable state and totals. The adapter supports the object-keyed aliases representation. A mailbox represents a user’s primary address. An explicit alias routes to its owner. Group and resource accounts, domain synonyms and list expansion are excluded. Read-only differences cause conflicts. No JMAP set calls are made.

The enabled bit reports the alias flag. Delivery and DNS verification are unknown, so verification flags remain false. A catch-all address pointing outside discovered user mailboxes is reported as present without an explicit default. Changes between such external destinations cannot be detected. Review the server configuration separately.

Management schema and examples

- https://stalw.art/docs/ref/object/account/
- https://stalw.art/docs/ref/object/domain/
