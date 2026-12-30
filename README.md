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

## Config checks

Each run warns about config entries it would otherwise ignore without a word: unknown top-level keys, unknown keys under `rules:`, `rules.per_address` entries that match no configured account, `spam_check`/`inbox_check` blocks placed under `rules:`, and unknown settings inside `spam_check`/`inbox_check` blocks. The warnings appear in the report.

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

## AI spam check (false positives)

When enabled, each regular run asks Claude to look through new messages in the spam folder and lists the ones that may be legitimate at the top of the report. It only reports: the spam folder is opened read-only and nothing is moved.

```yaml
spam_check:
  enabled: true
  mailbox: Spam                # folder to check
  sent_mailbox: Sent
  history_mailboxes:           # where to look for earlier mail from the same sender
    - INBOX
    - Receipts
  ignore_from_regex: '@(.+\.)?known-spammer\.example(>|$)'   # never sent to the AI
  # Defaults:
  # lookback_days: 7
  # max_messages: 100          # per run; the rest wait for the next run
  # model: claude-opus-5-6
  # api_key_name: anthropic    # entry in credentials_json
```

An account can override any of these with its own `spam_check:` block, including `enabled: false`. These blocks go at the top level or inside an account under `accounts:`, never under `rules:`.

Folders the config doesn't name are found from the server's special-use flags: the folder marked `\Junk` is used as the spam folder (Yahoo's `Bulk`, for example) and the one marked `\Sent` as the sent folder. The default name wins if that folder carries the flag. Default history folders the account doesn't have are left out. Anything you set explicitly is used as is.

Setup:

1. Install the SDK for the Python that runs the script: `pip install anthropic`. If the system Python refuses, use a virtual environment with `pyyaml` and `anthropic`, and run the script with that environment's `python`.
2. Add an API key to the account's `credentials_json` file: `"anthropic": {"api_key": "..."}`, next to the email entries (inside `accounts` if the file uses that form). To keep the key in a different file or under different names, set `api_key_file`, `api_key_name` and `api_key_field`, for example `api_key_file: ~/.passwords.json`, `api_key_name: Claude API key`, `api_key_field: scareduck-API-key`. If `api_key_file` is set and the key isn't there, the check fails with an error instead of trying other credentials. Without it, the SDK's own sign-in is used (`ANTHROPIC_API_KEY`, or `ant auth login`).
3. Try it without touching anything: `./mail-prune.py --checks-only --dry-run --verbose`

Notes:

- For each message, the program sends the From, To, Subject and Date headers, the SPF/DKIM/DMARC results, up to 1,000 characters of text, and counts of earlier mail from that sender to the Claude API.
- Each message is judged once and so appears in one report only. If the API call fails, the messages are retried on the next run and the failure is listed under Errors. Pruning is not affected.
- `--dry-run` still calls the API but does not mark messages as checked.
- `--checks-only` (formerly `--spam-check-only`, which still works) runs only the AI checks: no pruning and no SMTP notification.
- The check does not run with `--mailbox`.
- Candidates cause an SMTP notification even with `only_on_warnings: true`.

## AI inbox check (missed spam and junk-mail candidates)

The reverse of the spam check: each regular run asks Claude to look through new messages in the INBOX and lists two kinds of mail at the top of the report:

- **spam**: junk the provider's filter missed (phishing, scams, cold pitches).
- **commercial junk**: genuine marketing from companies you deal with, which belongs in your junk-mail folder rather than the INBOX. These are grouped by sender, each with a `from_regex` you can use in a mail-prune rule or a server-side filter.

It only reports: the INBOX is opened read-only and nothing is moved. Messages that one of the account's INBOX rules already matches are skipped and never sent to the AI, since pruning handles them anyway. Personal and transactional mail (receipts, shipping, bank alerts, sign-in notices) is never listed.

```yaml
inbox_check:
  enabled: true
  # Defaults:
  # mailbox: INBOX
  # junk_mailbox: Commercial Junk Mail
  # spam_mailbox: Spam         # or the server's \Junk folder
  # sent_mailbox: Sent         # or the server's \Sent folder
  # history_mailboxes: [INBOX, Commercial Junk Mail, Spam]   # those the account has
  # lookback_days: 7
  # max_messages: 100
  # ignore_from_regex: null
  # model: claude-opus-5-6
  # api_key_name: anthropic
```

Setup is the same as for the spam check, and an account can override any setting with its own `inbox_check:` block. Besides the evidence the spam check sends, each message includes whether you have opened it, and the sender counts cover the junk-mail and spam folders too. Each message is judged once.

Try it: `./mail-prune.py --checks-only --dry-run --verbose`

Tests: `python3 -m unittest`
