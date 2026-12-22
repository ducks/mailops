# Implementation plan

1. Inspect. Build strict v1 TOML, normalized account snapshots and capabilities, read-only HTTP and CLI. Gate further work on offline validation, pagination, privacy, authentication and rate-limit tests.
2. Manage. Import filtered snapshots without claiming resources. Bind ownership by account, resource and remote ID. Compare ordered maps and serialize complete preconditions. Test round trips and conflicts.
3. Reconcile. Require reviewed plans and explicit approval. Lock local state, record intent before each request, verify effects and stop on uncertainty. Test recovery, stale plans, missing IDs and convergence.
4. Operate. Add drift reporting, read-only DNS, CI, packaging, runbooks and an offline end-to-end rehearsal. No deletion or implicit adoption.

## Upstream evidence

Reviewed https://github.com/simple-login/app/blob/master/docs/api.md and handlers under
https://github.com/simple-login/app/tree/master/app/api/views
(alias.py, mailbox.py, custom_domain.py, alias_options.py).
Use Authentication with the raw key. GET /api/v2/aliases?page_id=0 returns an aliases array in an object, up to 20 per page. Continue to empty. Handler limit 50/minute/user. Discard latest_activity and unrelated fields. GET /api/v2/mailboxes wraps mailboxes, GET /api/custom_domains wraps the array in custom_domains in the upstream handler. Also accept the bare list shown in docs/api.md. Respect verified and is_verified.

PATCH /api/aliases/{id} accepts note and mailbox_ids. GET that resource around POST /api/aliases/{id}/toggle (100/hour). PATCH /api/custom_domains/{id} supports catch_all and mailbox_ids (100/hour). GET /api/v5/alias/options supplies can_create and signed_suffix for POST /api/v3/alias/custom/new. Require an exact custom suffix. No disabled-at-create field documented. Retry only rate-limited GETs once per request with a bounded delay. Never replay a mutation. Installations may differ.

https://simplelogin.io/pricing/ lists ten free aliases and Premium custom domains and additional mailboxes. Check actual account options and verification rather than assuming a subscription. See https://simplelogin.io/docs/ for setup.

The v3 creation handler new_custom_alias.py checks mailbox ownership and verification, normalizes the prefix and enforces ALIAS_LIMIT. The default in https://github.com/simple-login/app/blob/master/app/config.py is 100/day, 50/hour and 5/minute. Operators can override it.

The upstream alias tests at https://github.com/simple-login/app/blob/master/tests/api/test_alias.py exercise mailbox arrays and activity-dependent listing order. A repeated alias across pages aborts paginated discovery. Offset pagination cannot ensure an atomic snapshot while incoming activity reorders results. Compare the imported inventory with the dashboard before running manage.

Bulk discovery uses GET /api/export/aliases. The handler in app/api/views/export.py calls alias_export_csv in https://github.com/simple-login/app/blob/master/app/alias_utils.py which emits alias, note, enabled and space-separated mailbox addresses. This format omits IDs and aliases pending deletion. Use direct ID checks for managed resources in export-based plans. Retain full pagination for plans binding every alias ID. The v2 alias list accepts a JSON query in a GET body. The manage command verifies an exact address because the search also matches notes and substrings.
