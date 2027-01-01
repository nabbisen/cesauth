# Cron Triggers

One Cloudflare Cron Trigger runs all of cesauth's scheduled maintenance.
It ships configured in `wrangler.toml`:

```toml
[triggers]
crons = ["0 4 * * *"]    # 04:00 UTC, daily
```

If you remove the block, none of the tasks below run, and nothing warns you.

## What runs

Six passes run in this order. A failure in one does not stop the others.

| Pass | What it does | Deletes data? |
|---|---|---|
| `sweep` | Removes anonymous users older than 7 days that were never promoted. | yes |
| `audit_chain` | Verifies new [audit rows](../expert/audit-log-hash-chain.md) and advances the checkpoint. | no |
| `session_index_audit` | Compares the session index with the live sessions and reports drift. | no |
| `audit_retention` | Deletes audit rows older than `AUDIT_RETENTION_DAYS` (365). | **yes** |
| `session_index_repair` | Repairs that drift if `SESSION_INDEX_AUTO_REPAIR = "true"`. Otherwise it reports what it would do. | no |
| `deletion_sweep` | Deletes users whose request is still open when its waiting period ends. Nobody has to approve it. | **yes** |

`sweep` is also meant to remove abandoned authenticator-app enrolments
older than 24 hours. It currently does so only on days when at least one
anonymous user is removed.

## Checking that it ran

Each pass records its last run, and the record is kept for 8 days:

```sh
for p in sweep audit_chain session_index_audit audit_retention \
         session_index_repair deletion_sweep; do
  wrangler kv key get --binding CACHE --remote "cron:last-run:$p"; echo
done
```

The console's Operations screen lists the tasks, but not their results.

Each record holds the start and finish times, `success`, and an error
message if there was one. For `session_index_repair`, `mode` always says
`dryrun`, even when repairs are on; its log line tells you which it was.

Cloudflare also lists past invocations in the Worker's settings, under
Trigger Events.

The log line from `sweep` is either
`anonymous sweep complete: 12/12 rows deleted` or, on a day with nothing
to remove, `anonymous sweep: nothing to do`. Both are healthy.

## Running it by hand

**Locally:**

```sh
wrangler dev --test-scheduled
# in another terminal:
curl "http://localhost:8787/__scheduled?cron=0+4+*+*+*"
```

Pass the `cron` value exactly. The Worker compares it with the configured
string and ignores anything else, with a warning in the log.

**In production** there is no "run now". Wait for the next run, or test on
staging. Do not change the schedule to force a run: a different cron
string matches nothing, so no pass runs at all.

## Changing the schedule

The string `"0 4 * * *"` is also matched in `crates/backend/src/lib.rs`.
Changing only `wrangler.toml` turns all maintenance off. Change both, and
rebuild.

## Adding a task

Add the work to the existing 04:00 branch of `scheduled` in
`crates/backend/src/lib.rs` if daily is enough, and record it with
`cron_status::record_cron_pass` so that its result can be read. For
another schedule, add the string to both `wrangler.toml` and the `match`.
Then update the table above.

Cloudflare may start a run a few minutes late, and does not repeat a
missed one. Every pass is written so that the next run catches up.
