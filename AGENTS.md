# MailOps

Read docs/agents.md for the development workflow, code map and safety constraints. README.md covers first use. See docs/operations.md before changing ownership, approval or recovery behavior.

- Use synthetic fixtures and loopback HTTP for development. Keep real credentials, inventories, saved plans and state out of this checkout.
- Run `make check` before handing off changes. Use `make setup` once if locked dependencies are missing.
- Preserve explicit adoption, reviewed plans and read-back verification. Never retry a toggle blindly.
- Use `git merge --no-ff` for merges.
