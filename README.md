# mail-prune

`mail-prune.py` now supports pruning one or many IMAP accounts in a single run.

## Config formats

### Legacy single-account config (still supported)

```yaml
account:
  username: me@example.com
  credentials_key: me@example.com
  credentials_json: ~/.config/mail-prune/creds.json
  host: imap.example.com
  mailbox: INBOX
  action: copy_to_folder
  target_mailbox: PurgeQueue

rules:
  - name: old-newsletters
    days: 14
    from_regex: "newsletter@"
```

### Multi-account config

```yaml
accounts:
  - username: me@example.com
    credentials_key: me@example.com
    credentials_json: ~/.config/mail-prune/creds.json
    host: imap.example.com
    action: copy_to_folder
    target_mailbox: PurgeQueue

  - username: alerts@example.net
    credentials_key: alerts@example.net
    credentials_json: ~/.config/mail-prune/creds.json
    host: imap.example.net
    mailbox: Alerts
    action: copy_to_trash
    trash_mailbox: Trash

rules:
  global:
    - name: old-newsletters
      days: 14
      from_regex: "newsletter@"

  per_address:
    me@example.com:
      INBOX:
        - name: repo-notifications
          days: 7
          subject_regex: "\\[repo\\]"
      Commercial Junk Mail:
        - name: junk-folder-expiry
          days: 30
          subject_regex: ".*"

    alerts@example.net:
      - name: old-alerts
        days: 2
        from_regex: "alerts@"
```

`rules.global` applies to every account. `rules.per_address.<username-email>` applies only to that account.

An account's `mailbox` is optional and defaults to `INBOX`. It sets the account's *primary* mailbox: the one that `rules.global` and plain-list `per_address` rules apply to. In the example above, `alerts@example.net` sets `mailbox: Alerts`, so its plain-list rules and the global rules run against `Alerts`.

`per_address.<email>` takes one of two forms:

- **A list of rules** (as for `alerts@example.net`). These apply to the primary mailbox.
- **A map of mailbox name to rules** (as for `me@example.com`). Each list applies **only** in its own mailbox. Global rules still apply to the primary mailbox. A `.*` rule under `Commercial Junk Mail` never touches `INBOX`.

### Match a header by name

`header_exists` checks for the presence of one email header by name, case-insensitively. An empty header still counts as present. Use `match: all` to require both the sender and the header. The default, `match: any`, matches when any configured condition is true.

```yaml
rules:
  - name: choovio-mailing-list
    days: 14
    match: all
    from_regex: '(^|<)sales@choovio\.com(>|$)'
    header_exists: List-ID
```

Header rules work in TTL mode and in `--ignore-age` sweeps. On the first TTL run with a header rule, existing cache entries without header names are refreshed automatically.

### Scope a rule to specific mailboxes

By default a rule applies only to the account's primary mailbox: its configured `mailbox` (default `INBOX`), or the `--mailbox` folders when you pass that flag. A rule is *scoped* when it sits under a mailbox key in `per_address` (see above), or when it has its own `mailboxes` key (one name or a list). The `mailboxes` key is mainly for `rules.global`, where there is no per-mailbox section. A rule under a mailbox key must not also set `mailboxes`. Scoped rules never touch the primary mailbox unless they name it.

```yaml
rules:
  global:
    - name: junk-folder-expiry
      days: 30
      subject_regex: ".*"
      mailboxes: [Commercial Junk Mail, Spam]
```

On a normal run (no `--mailbox`), every mailbox named by a scoped rule is scanned along with the primary one, using TTL mode, and only the rules that apply to it. With `--mailbox`, only those folders are scanned, and each one gets only the rules that belong to it. Unscoped rules belong to the account's configured `mailbox`, so `--mailbox Spam` does not run your INBOX rules against Spam. To run another mailbox's rules on an archive folder, borrow them with `--rules-from`:

```
mail-prune.py --mailbox Archive/2024 --rules-from INBOX
```

A `--mailbox` folder with no rules of its own and no `--rules-from` is skipped with a warning. `INBOX` is matched case-insensitively. Other names must match exactly. If a mailbox named by a scoped rule doesn't exist on an account (common with `rules.global` rules), that mailbox is skipped with a warning and the account's other mailboxes are still processed. A missing `--mailbox` folder is still an error. The destination mailbox (`target_mailbox`/`trash_mailbox`) is never scanned. If a scoped rule or `--mailbox` names it, that account fails with an error.

## Multi-account behavior notes

- Best effort: one account failure does not abort other accounts.
- If an account resolves to zero rules, it is skipped with a warning.
- Notifications are consolidated into a single run-level message.
- Cache rows are synced each run: `msg_cache` rows for UIDs no longer in the mailbox are pruned.

## CLI account/mailbox selection behavior

- `--address <email>` limits processing to a single configured account whose `username` matches that address.
- `--mailbox <name>` can be repeated and overrides configured default mailbox selection. Each folder uses only its own rules.
- `--rules-from <mailbox>` (repeatable, requires `--mailbox`) also applies the rules belonging to that mailbox.
- If `--mailbox` is provided, `--ignore-age` defaults to enabled (archival-folder behavior). A warning is printed to stderr when this happens implicitly.
- `INBOX` is case-insensitive everywhere: `--mailbox Inbox`, `mailbox: inbox` and `INBOX` all refer to the same mailbox and share cache, queue and rule state. Rows that older versions stored under another spelling are merged into `INBOX` automatically on startup.
- Use `--noignore-age` to force TTL mode even when `--mailbox` is specified.
