# Changelog

Versions follow [semantic versioning](https://semver.org). A change to the
hashing or schema version (`V` in `aingram_core.py`) is always a major version.

## 2.4.0 (2026-12-09)

- Time strengthens nearby links: linked entries written close together pull
  harder, up to +50% on the same day, halving every 3 days apart. Time alone
  never links anything. Nearby entries report `days_apart`.
- write suggests connections: when a new entry shares rare keywords with recent
  entries under other subjects that it doesn't cite, the result lists up to 3
  as `related`, with a hint to write the connection with refs if there is one.
- The write and recall descriptions encourage reusing keywords and writing
  connections down with refs.

## 2.3.0 (2026-12-09)

- Nearer is richer: recall by query also returns `nearby`, up to 3 entries
  linked to the strongest hits by refs, by subject, or by shared keywords
  (rare keywords count more), even when they don't contain the query's words.
  Each says which hit it is near and how. Hits are unchanged, and being listed
  never slows an entry's fading.

## 2.2.0 (2026-12-09)

- Search finds partial matches: an entry no longer has to contain every word of
  a query to be found. Entries matching more of the words, and rarer ones, rank
  higher.
- A word in an entry's keywords counts most, then the excerpt, then the
  subject, then the body.

## 2.1.0 (2026-11-07)

- Forgetting has a daily limit per voice, `daily_redact_cap` in the policy (10
  when left out, so policies approved earlier are covered too). Forgetting from
  the admin page, signed by the wallet, has no limit. Tombstones no longer count
  against the daily write cap.
- The nightly backup fails, keeping the last good full copy, when more than 10
  entries were forgotten since the last run (`AINGRAM_BACKUP_MAX_FORGOTTEN`).
  Accept it once with `--accept-forgetting`, or on GitHub with the workflow's
  "accept forgetting" box.

## 2.0.0 (2026-11-02)

- The excerpt is a clue and the body is the memory: tool descriptions and
  parameter help say so, and boot, recall and read point agents to the body.
- write requires a body. A body that only repeats the excerpt is written with
  a note suggesting a fuller one. An over-long excerpt is refused with advice
  to move the detail into the body. Imports require a body too.
- Boot's tail entries carry body_chars, the length of each body.

## 1.0.0 (2026-11-02)

The first release.

- Append-only, hash-chained memory log in SQLite, with forgetting by tombstone
  and published test vectors for the hashing.
- Policy for each voice (brain, code, admin), stored in the database and only
  in force once the admin wallet approves it.
- MCP server with five tools (boot, recall, read, write, redact): bearer keys
  for Claude Code, OAuth for Claude's connector, each grant approved by wallet.
- Fading in the read path, salience ranking, and a boot budget that never
  trims the pinned core.
- Wallet-gated admin page: overview, memory, policy, keys and activity, with
  every change signed by the admin wallet.
- Nightly off-server backup that checks the chain, the policies and the keys
  against the last good copy.
- Wallet-approved import of existing memory, keeping sources and original
  dates.
- Plain-language docs site.
