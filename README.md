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
    mailbox: INBOX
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
      - name: repo-notifications
        days: 7
        subject_regex: "\\[repo\\]"

    alerts@example.net:
      - name: old-alerts
        days: 2
        from_regex: "alerts@"
```

`rules.global` applies to every account. `rules.per_address.<username-email>` applies only to that account.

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

## Multi-account behavior notes

- Best effort: one account failure does not abort other accounts.
- If an account resolves to zero rules, it is skipped with a warning.
- Notifications are consolidated into a single run-level message.
- Cache rows are synced each run: `msg_cache` rows for UIDs no longer in the mailbox are pruned.

## CLI account/mailbox selection behavior

- `--address <email>` limits processing to a single configured account whose `username` matches that address.
- `--mailbox <name>` can be repeated and overrides configured default mailbox selection.
- If `--mailbox` is provided, `--ignore-age` defaults to enabled (archival-folder behavior).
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

An account can override any of these with its own `spam_check:` block, including `enabled: false`.

Setup:

1. Install the SDK for the Python that runs the script: `pip install anthropic`. If the system Python refuses, use a virtual environment with `pyyaml` and `anthropic`, and run the script with that environment's `python`.
2. Add an API key to the account's `credentials_json` file: `"anthropic": {"api_key": "..."}`, next to the email entries (inside `accounts` if the file uses that form). Without it, the SDK's own sign-in is used (`ANTHROPIC_API_KEY`, or `ant auth login`).
3. Try it without touching anything: `./mail-prune.py --spam-check-only --dry-run --verbose`

Notes:

- For each message, the program sends the From, To, Subject and Date headers, the SPF/DKIM/DMARC results, up to 1,000 characters of text, and counts of earlier mail from that sender to the Claude API.
- Each message is judged once and so appears in one report only. If the API call fails, the messages are retried on the next run and the failure is listed under Errors. Pruning is not affected.
- `--dry-run` still calls the API but does not mark messages as checked.
- `--spam-check-only` skips pruning and the SMTP notification.
- The check does not run with `--mailbox`.
- Candidates cause an SMTP notification even with `only_on_warnings: true`.

Tests: `python3 -m unittest`
