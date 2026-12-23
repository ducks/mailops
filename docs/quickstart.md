# Five-minute quickstart

Change the description of one existing SimpleLogin alias and verify that MailOps has nothing left to change. The only remote write is the approved note update in step 4. Forwarding destinations and enabled status stay the same.

## 1. Install and try the offline demo

On Linux with current stable Rust and a linker, run

```sh
cargo install mailops --locked
mailops --version
mailops demo
```

The demo uses a simulated account. You can stop here without credentials. Allow extra time for the first Rust build and for provider rate limits.

## 2. Import one alias

Choose an existing alias whose note you can change. Replace `hello@mail.example.org` throughout with its full lowercase address. Use a new private directory outside the source checkout.

Sign in to SimpleLogin as usual, including through Proton if applicable. Generate a dedicated SimpleLogin API key in account settings. Set `SIMPLELOGIN_API_KEY` in the current shell using a secret manager or a hidden prompt. Keep the key out of TOML, shell history and Git.

In Bash, use

```bash
umask 077
mkdir ~/mailops-private && cd ~/mailops-private
read -rsp 'SimpleLogin API key: ' SIMPLELOGIN_API_KEY && export SIMPLELOGIN_API_KEY
echo
```

In Nushell, use

```nu
^mkdir -m 700 ~/mailops-private
cd ~/mailops-private
$env.SIMPLELOGIN_API_KEY = (input --suppress-output 'SimpleLogin API key: ')
```

Check that the directory is empty before continuing. These commands work in either shell.

```sh
mailops import --provider simplelogin --alias hello@mail.example.org
mailops validate
mailops plan
```

Expect one imported alias, zero managed resources and zero changes. Check for conflicts marked `!` even if the command succeeds. Import may also include the domain and referenced mailboxes. Compare mailops.toml with the dashboard and resolve unexpected differences before continuing.

## 3. Preview a note change

`manage` checks the address and saves its provider ID locally. The first `describe` previews the edit. The second updates your TOML. Choose a different note if the alias already says “New inquiries”.

```sh
mailops manage hello@mail.example.org
mailops aliases describe hello@mail.example.org "New inquiries" --dry-run
mailops aliases describe hello@mail.example.org "New inquiries"
mailops validate
mailops plan --out note.plan
```

**Stop and review.** Look for exactly one update to your alias, with only the description changing. For example, if the original note was “General inquiries”, the plan should include

```text
simplelogin  ~ Update alias hello@mail.example.org
    description  "General inquiries" -> "New inquiries"
```

If you see another action, a conflict or an unexpected old value, investigate before approving anything. Keep the plan private. It can contain account inventory beyond the selected alias.

## 4. Approve and verify

Only run this command if you want the reviewed change to go live.

```sh
mailops apply note.plan --yes
```

After a successful apply, check the note in SimpleLogin and run

```sh
mailops drift
mailops plan
```

Both should show **0 changes, 0 deletions, 1 managed** and no conflicts. To restore the original note, repeat steps 3 and 4 with its previous value and a fresh plan filename. Use `""` for an empty note.

If the plan is stale, review a fresh plan. If a write is uncertain, check `mailops status` and follow the recovery steps in docs/operations.md before retrying.

## Keep the configuration private

For a repository with validation CI, run `sh examples/private-gitops/init.sh "$HOME/mailops-private-repo"` from the MailOps source tree or extracted release archive. Follow the new README.md to bring an existing configuration. Keep the original directory and its ownership state until you have verified the move.

Close the shell when finished to clear the session variable. Before using private Git, review the addresses and notes in mailops.toml. Exclude `.mailops/`, `*.plan`, `*.plan.json`, `*.mailops-backup` and `.env*` from Git. Back up ownership state separately. See docs/operations.md for GitOps and recovery guidance.
