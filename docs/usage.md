# User guide

## Scan and quota

Start read-only. `scan` shows individual findings, while `scan --summary` groups the same detected bytes and inodes by source.

```sh
degu scan
degu scan --summary
```

A bare `degu scan` checks known cache sources and any persistent `roots` configured for read-only discovery. Positional project roots are additive: `degu scan .` still checks the same known caches and also recursively includes build artifacts under the current project, while `degu scan PATH` does the same for another project tree. `PATH` may be a parent directory holding many projects, such as `~/code`: discovery recurses into every project beneath it. To inspect only project artifacts, run `degu scan --only artifacts .`. Configured roots never authorize cleanup: pass the project root explicitly to `degu clean PATH --dry-run` before its findings can enter a clean plan.

`quota` is independent from discovery. It asks the filesystem for authoritative usage and configured soft and hard limits, and leads with one of them: `At limit` when usage has reached a hard limit or passed a soft limit whose grace has expired, and otherwise `Highest use`, the limit with the largest fraction used. A user can have no limit of their own and still be nearly out of a project's inodes, so no configured limit on one line does not mean no limit.

`Highest use` is a hint, not a prediction of what fills first. A fraction says nothing about room: a user at 990 of 1000 GiB leads over a group at 9 of 10 GiB, though the group has 1 GiB left and the user 10. Space and inodes share no unit either, so which runs out first depends on what is written next. A limit that has been reached leads regardless: a project at its inode hard limit leads over a user at 120% of a soft limit still in grace, because the grace on the second has not run out. `At limit` states the numbers and no more. degu does not ask whether a limit is enforced, and ext4 can keep counting with enforcement off, so usage can sit past a hard limit with writes still succeeding. Every limit is listed below the lead.

The validated providers cover three cases. Linux VFS quota on ext4 reports the effective user. Lustre, through the `lfs` client tool, reports the effective user, the project the path is charged to (project 0 means it has none), and the group a new file there is charged to: a setgid directory's group, or else the process's. This is field-validated on a Lustre 2.15 client; both the legacy and current lfs column-header formats are parsed, the current format covered by fixtures derived from upstream source. Lustre grace deadlines are derived from lfs countdowns and are accurate to a few seconds; an expired grace period reports no deadline (JSON null). NFS, through `/usr/bin/quota` and the server's rquota service, reports the effective user and that same group, field-validated on an NFSv4.2 home served by VAST with quota-tools 4.05. A row with zero limits is the server saying it has none, and a row has to name both this mount's source and its path, so one for another server at the same path is refused.

Only the user's failure fails the command. A group or project that could not be read is reported as such with its reason: the NFS server this was validated on answers rquota for users and refuses it for groups. `limits_complete` is then false in `--json`, the text says the lead may not be the one that matters, and a missing limit is reported as unknown rather than as none. Not being able to tell which group applies is reported the same way, rather than assuming the process's. The JSON keeps the user at the top level and adds `other_subjects`, `leading_limit` with its `at_limit` flag, and `limits_complete`. Other Linux filesystems and macOS report unsupported; unavailable and permission-denied providers also fail instead of falling back to filesystem capacity or scan totals.

A filesystem whose server has gone away can block any call into it, so `degu quota` gives up after 45 seconds, reports the provider unavailable, and takes any tool it had running with it. On NFS this can happen even when this mount is healthy, because quota-tools scans every mount in the table before it filters. For the same reason NFS is read only by `degu quota`: a clean, which waits on its quota observation, reports NFS unsupported there.

```sh
degu quota
```

Human findings adapt to the terminal width; normal layouts middle-truncate long paths with the basename preserved, and the details view and JSON keep them in full. Redirected output remains deterministic.

An ellipsis marks omitted path components, and `~` means `$HOME`; shortened human paths are never presented as complete. Human views render terminal controls, invisible Unicode, and backslashes as visible escapes. Use the details view for absolute paths and cleanup rationale, or JSON to preserve exact path data:

```sh
degu scan --details
degu clean --details --dry-run
degu scan --json | jq '.findings[].path'
```

Finding objects in the `findings` and `runtime` arrays of `scan --json`, and the `planned` and `excluded` arrays of `clean --json`, include `recovery`, `ownership`, `confidence`, and the derived `disposition`; `hazard` is present only when known. Consumers must treat unknown enum values as non-cleanable.

A finding's classification lives in nested objects, so automation should key on `disposition.mode`, which is `eligible`, `opt_in`, or `report_only`. A `reason` field is added only for non-eligible findings, and `recovery` carries its own `kind` and `cost`:

```console
$ degu scan --json | jq '.findings[0] | {ecosystem, kind, path, disposition, recovery, ownership, confidence}'
{
  "ecosystem": "pip",
  "kind": "package_cache",
  "path": "/home/researcher/.cache/pip",
  "disposition": {
    "mode": "eligible"
  },
  "recovery": {
    "cost": "cheap",
    "kind": "regenerable"
  },
  "ownership": "standalone",
  "confidence": "verified"
}
```

Select only what degu would clean by default:

```sh
degu scan --json | jq '.findings[] | select(.disposition.mode == "eligible") | .path'
```

A consumer that keys on `disposition.mode` fails safe: if a future field is renamed or missing, the filter matches nothing, so automation cleans nothing rather than the wrong thing.

Scans are complete by default and have no implicit time budget. `--budget` is the only intentional truncation control, and its clock starts immediately before collection.

- **Truncation control.** Once expiry is observed, degu does not start another root, directory, entry, or adapter-owned enumeration unit. Requested project roots are validated before a zero budget can short-circuit collection, so invalid input remains an error.
- **Scheduling order only.** Roots that may yield actionable findings run before roots known to be report-only, but this static scheduling hint never grants cleanup authority. A root reached through an environment-variable redirect keeps an early slot only when a valid CACHEDIR.TAG corroborates it at scheduling time; otherwise it is deferred behind verified actionable roots. That scheduling probe orders work only — cleanup authority re-checks the tag after scanning.
- **Bounded overshoot and safety finalization.** In-flight filesystem operations cannot be safely preempted, so each active worker may finish its current operation before degu observes the deadline. Cooperative overshoot is bounded to those current operations and one candidate batch that an adapter has already returned. Degu completes the claims, protection, and classification checks for that batch because skipping safety finalization is not acceptable; this work does not discover more candidates.

For `scan --json`, each section is `complete`, `incomplete` when one or more paths could not be fully inspected or classified, `truncated` when the deadline expired, or `not_requested` when that section was not selected. A truncated scan is an honest successful report and exits 0. Automation must inspect completeness and treat both `incomplete` and `truncated` sections as lower bounds. In `scan --summary --json`, every source row and total carries the corresponding `lower_bound` boolean.

Missing, unreadable, non-directory, and protected mixed-state project roots fail the command instead of producing an empty successful report. A nested unreadable directory inside a valid root no longer fails the scan: it is recorded as an incomplete region, the section reports `incomplete`, and totals become lower bounds. A broader project root remains usable because protected subtrees are pruned before classification. See the [protected-path and symlink rules](safety.md#protected-paths-and-symlinks) for the exact boundary.

## Clean and recover

Preview the **Eligible to clean** plan before staging it in degu's undoable trash:

```sh
degu clean -n
```

The preview does not modify data, and it is honest about execution: every planned finding passes through the same metadata-only sealed-staging admission assessment that production re-verifies. Findings that sealed staging cannot execute are moved out of the **Eligible to clean** totals into explicit **Blocked by sealed staging preflight** or **Needs execution validation** groups with their reasons, and `--json` reports a `staging_preflight` entry aligned with each planned item. A source whose name the trash cannot hold once a reservation's sequence and a dash are put before it is blocked as `trash_name_too_long`, and a clean refuses it before preparing the trash. The preview reads no trash, so it checks the name behind the first sequence, `0001-`. A clean checks it behind the sequence its reservation takes, one past the highest-numbered entry in the trash, so a name that fits behind `0001-` but not behind a five-digit sequence is refused once that entry reaches 9999. The preview also measures the seal WAL without taking its lease: `--json` reports `wal_room` — its `limit`, what its frames hold (`committed`), what entries already in the trash hold for their own undo or purge (`reserved`), what is left for new staging (`available`), and what the clean's lease would compact away before staging anything (`reclaimable`) — or `unavailable` with the reason it could not be read. Each assessed item's `wal_needed` is what its whole life needs from that room. Items are measured in plan order against what the items before them would leave, and one that does not fit is blocked as `wal_full` with what it `needed` and what was `available`. The preview counts an item's trash name and the cleaning process's id at their longest, and staging measures the same room again under the lease with the real ones: an item the preview admits is admitted unless the trash changed in between or an item before it could not be assessed or sized. An item it blocks may still fit, at shorter lengths, in what compaction gave back, or in room the items before it did not take, since any of them may fail before writing anything and the clean goes on to the next; so the items after it are measured as if it had been staged. An explicit `--path`/`--review` selection is assessed atomically: if any selected item fails preflight, the whole batch is rejected before any source, trash, or WAL mutation and the remaining items report `not_attempted`. Room in the seal WAL is not part of that batch check: staging refuses an item that does not fit when it reaches it, and the items staged before it stay staged.

Running `degu clean` without `--purge` stages the current **Eligible to clean** findings; staged entries later expire under the [seven-day purge policy](safety.md#staging-undo-and-purge). Sources outside HOME are supported when degu can create or validate a private trash domain on the same mount; cross-mount copy/delete remains forbidden. A source on a filesystem degu cannot seal, such as NFS or Lustre, [moves by path](safety.md#staging-by-path). The authority anchor and WAL store may be on different mounts from that data domain.

A successful `clean --json` report includes the findings scan's `completeness`. An incomplete scan may return an empty plan but cannot authorize an incompletely measured item; a truncated scan always fails. A location that could not be fully measured — an unreadable directory, a probe error — never enters a plan. A whole-plan clean proceeds beside such locations only when every one of them compares clear of every planned location, and the output names what it left out. The comparison uses canonical paths and the directory identity of each location's root and ancestors, in both directions, so it sees a symlink or bind mount that resolves onto a planned location. It does not see inside a region degu could not walk, so a bind mount of part of a planned location placed within one still compares clear; an incompletely measured region containing or inside a planned location, one that cannot be resolved, or incompleteness events the scan could not locate reject the plan before staging, because an unclassified ancestor could have claimed a planned location. Deliberate protected exclusions (AI-tool and credential directory prunes) inside a measured cache keep the scan `incomplete` and its totals lower bounds but do not block the plan, because a pre-descent name-based prune cannot change which findings are eligible. A clean narrowed with `--path` proceeds only when every selected location was itself fully measured and every incompletely measured region is provably disjoint from the selection — such a region overlapping the selection could change which findings the selection matches, so it is refused. An ecosystem cache finding that itself contains a protected exclusion stays visible as report-only and is refused individually when selected; a project build-artifact or checkpoint claim that contains one is withheld from the report entirely and surfaces only through the scan's incomplete marker and the clean disclosure count.

After reviewing the plan, run:

```sh
degu clean
```

**Needs review** findings remain excluded, and the output explains why. It highlights the largest review location with its exact path and a copyable `degu clean -dn --review PATH` command. `--review PATH` is only shorthand for the existing `--include-review --path PATH` combination: it opts in one exact location without changing eligibility rules. A location that needs review only because its layout looks like a tool's cache has to be named by that exact path, or swept up by `--include-review` with no `--path`; a selection of a directory above it never brings it in. Run that preview first; its `Next` command preserves the same path and filters for execution. **Not managed** findings cannot enter a clean plan. See [cleanup states and their underlying facts](safety.md#cleanup-states-and-underlying-facts) for the full policy.

Newly staged entries remain reversible and continue to count against your quota. `degu undo` restores them to their original paths without releasing quota; only purging permanently deletes them.

Choose one outcome for the staged data. Do not run both branches for the same clean operation.

Restore the latest clean operation:

```sh
degu undo
```

One clean is one reclamation group, and `degu undo` on its own takes the newest group that can still be restored. To reach an earlier one, name it. The identifier is on every staged entry in `degu trash list --json`, in `degu ops --json`, and in what an earlier undo reported; naming a group that cannot be restored fails and lists the groups that can.

Which record authorizes that restore depends on the lifecycle that staged the entry, and the two do not share one: the operation log answers for a legacy-cleaned entry and the seal WAL for a sealed one. Each execution row of `clean --json` names its own in `restore_authority` — `operation_log`, `seal_wal`, or `none` for a row that moved nothing, whose object is already deleted, or that only manual recovery can reach. A consumer must treat an unknown spelling as `none`.

```sh
degu undo --reclamation-id ID
```

Or inspect every trash entry, including legacy interrupted claims and entries from earlier clean operations, then permanently delete the fixed reviewed plan:

```sh
degu trash list
degu trash purge
```

`--path` narrows that plan to entries staged from at or under a path, so space can be reclaimed from one origin while the rest stay restorable by `degu undo`. It is repeatable, takes the same confirmation as a full purge, and matches the origin recorded in the operation log — the selector is resolved the same way that origin was, so a relative path, a `..`, or a symlinked ancestor all name the place they point at. The staged location itself is gone by then, so only the part of the path that still exists can be resolved; a selector that reaches no staged origin says so rather than reporting a purge of nothing:

When a clean staged onto another filesystem, degu registered the trash root it created there. If that filesystem later goes away, every trash command warns about the registration it can no longer reach. Reconnect it to reach what it holds, or drop the registration once it is no longer wanted — the root and both logs are left alone, and nothing will point degu back at it:

```sh
degu trash forget /mnt/scratch/.degu-trash
```

```sh
degu trash purge --path ~/.cache/huggingface
```

To select one particular staged copy, use `--entry` with its trash path from `degu trash list`. It is repeatable, matches the exact entry rather than its original location, and cannot be combined with `--path`. If a selected entry is no longer available, the command refuses the selected plan. Interrupted purge claims remain part of the full-purge workflow.

A sealed purge interrupted after its durable WAL claim is different: startup marks it `RecoveryRequired`; it does not become a legacy claim that `trash purge` may guess or retry. `degu doctor` names the transaction.

A deletion that completed but could not be written to the operation log is reported apart from one that did not delete, because only the second is worth repeating. Both `trash purge --json` and the `expiry` section of `clean --json` list entries to retry under `failed` and completed-but-unrecorded deletions under `unrecorded`; a run whose only fault is an unrecorded deletion warns and exits 0. The `degu ops` history will not show such a deletion, so reconcile it against `degu trash list` rather than repeating it.

For immediate permanent deletion, use `degu clean --purge`. Successfully purged entries cannot be restored. The [staging, undo, and purge policy](safety.md#staging-undo-and-purge) defines the confirmations and fixed-plan guarantees for both purge commands.

## Read the operation log

`degu ops` prints what degu has recorded about its own mutations: the cleans, restores, and purges it performed, oldest first.

```sh
degu ops
degu ops --json
```

What a record means depends on which lifecycle wrote it, and both appear in one log.

Sealed staging writes once, after its own durable record of the operation has reached the new state. A completed `trash`, `restore`, or `purge` record is a report that this already happened; there is no `pending` record before it, and the absence of one says nothing about whether an operation began. The authority for that is the sealed store's write-ahead log, which `degu ops` does not read: use `degu doctor` for the account's recovery state and `degu trash list` for what can be recovered now.

Legacy Clean writes twice, once as `pending` before it begins and once with its result, because that log is its own recovery authority and has to distinguish work that finished from work that stopped partway. The table reports a `pending` record whose completion never arrived as `interrupted`, which is how you find such a mutation. `--json` reports the recorded outcome verbatim and so shows it as `pending`. A consumer that needs the same answer applies the rule the table applies: a `pending` record was interrupted when the record immediately after it is missing, is itself `pending`, or names a different action, path, trash entry, or reclamation identifier. Searching further down the log instead would miss an interruption, because a later clean of the same location writes a completion that matches on action and path alone.

The two views do not carry the same fields. The table shows the timestamp, command, action, path, and outcome. `--json` adds the degu version that wrote the record, the bytes and inodes it accounted for, the trash entry a staged copy went to, and `reclamation_id` — the identifier shared by every entry one clean moved, which `degu undo` also reports. The identifier has no column in the table, so read `--json` for it.

This log is degu's account of what it did, and is not a substitute for `degu trash list`: the listing answers what can be recovered now, and the log answers what happened.

## Review and decide interactively

The commands above express a policy. Some decisions are not a policy: on a node where the reclaimable space is model and compile caches, which model is coming back next week and which is not is a judgement about one location, and a rule cannot capture it. Writing it down means transcribing paths out of a report that has already scrolled past.

```sh
degu tui
```

This runs the scan a clean would run, shows its findings alongside the current staging trash, and lets you decide per location. Project roots are the one difference from `degu scan`: a review collects under the authority its clean will have, so it covers the roots named on its own command line and not the ones configured for read-only discovery — exactly the set `degu clean` acts on. Pass a root to `degu tui PATH` to decide on it, or run `degu scan` to read what the configured roots hold. Space puts a finding in the clean plan or takes it out; **Eligible to clean** findings start in it and **Needs review** findings start out, so including one is still an explicit act for one location at a time. An eligible finding that sealed staging would refuse — for its tree, or because the seal WAL has no room for it beside the findings before it in the plan — starts out as well, reads `Blocked`, and its panel says why. The room is measured again whenever the plan changes; a **Needs review** finding you put in is not sized here, and `p` previews the plan with it. **Not managed** findings cannot be put in from here, exactly as they cannot from the command line. `t` shows the staging trash, where space chooses entries for permanent deletion; nothing there is chosen for you. `c` runs what you decided.

The interface passes its choices to `degu trash purge` and `degu clean`. Clean requests preserve the scan's filters, project roots, and limits, and explicitly name every chosen finding, including the initial Eligible to clean selection. Staged choices use `--entry`, so copies from the same original location can be selected independently. Permanent deletion runs first. Each half prints its own plan and takes its own confirmation, including typing the word for irreversible removal; refusing permanent deletion cancels the clean with it. The equivalent command line is printed before each, with quoted paths and the same arguments.

Because there is no background timer, a confirmed clean also runs the [seven-day expiry plan](safety.md#staging-undo-and-purge). The staged screen uses that plan to distinguish expiry candidates from explicitly chosen entries and entries outside both plans. Unsupported purge entries remain staged; displayed plan sizes do not promise an equal reduction in quota. If every clean finding is unselected, `p` reports an empty selection and `c` runs only any explicitly chosen trash purge, without automatic expiry.

`degu tui` requires an interactive terminal on both stdin and stdout, and refuses before taking the screen. Use `degu scan` for output that survives a pipe or a log.

## Tool-native reclaim (advanced)

Normal `clean` reports uv caches as **Not managed** because uv owns their internal cleanup rules. For uv 0.11.21 through 0.13.14, degu can validate and run the tool's fixed ordinary prune while keeping both authority inputs explicit:

```sh
degu reclaim uv -x /absolute/path/to/uv -c /absolute/path/to/uv-cache -n
```

`-x`/`--executable` selects the exact uv binary; `-c`/`--cache-dir` selects its active cache root. The `-n`/`--dry-run` preview creates a private executable snapshot, starts only that snapshot with `-V`, and validates the selected cache namespace. It does not run prune, but the selected binary is not sandboxed.

After reviewing the preview, rerun without `-n` and type `prune`:

```sh
degu reclaim uv -x /absolute/path/to/uv -c /absolute/path/to/uv-cache
```

This action revalidates the held executable and cache namespace immediately before spawning a fixed ordinary `uv cache prune`. It bypasses degu trash, has no exact item or byte preview, and cannot be undone. Degu deliberately does not search `PATH`, infer a cache root, accept a uv release whose prune it has not read, or provide a one-flag shortcut: shortening those authority inputs would make a different object eligible for deletion. Reviewed automation may use `-y`; mutating JSON requires `-y`.

## Relocate future caches

Direct future cache writes to persistent scratch by replacing `/scratch/$USER` with an absolute scratch path provided by your system. Capture the generated script without masking the command's exit status:

```sh
relocate_script=$(mktemp "${TMPDIR:-/tmp}/degu-relocate.XXXXXX")
degu relocate "/scratch/$USER/degu-cache" > "$relocate_script"
```

`relocate` prints configuration; it does not move existing data or edit your shell profile. After the command succeeds, review the file before loading it:

```sh
cat "$relocate_script"
. "$relocate_script" && rm -f "$relocate_script"
```

Add the reviewed export lines to your shell profile to direct future logins to the same cache paths. Existing data stays in place.

By default, `degu relocate TARGET` performs no filesystem mutation. To initialize the proposed cache roots before receiving the script, opt in with `--init`:

```sh
relocate_script=$(mktemp "${TMPDIR:-/tmp}/degu-relocate.XXXXXX")
degu relocate --init "/scratch/$USER/degu-cache" > "$relocate_script"
```

`--init` creates only the exact cache roots named by cache-specific relocation exports, with mode `0700`, and writes a standard `CACHEDIR.TAG` with mode `0600` in each root. It does not tag the target base, initialize mixed-state homes such as `HF_HOME` or `CARGO_HOME`, move existing cache contents, or edit shell profiles. A pre-existing cache root is accepted only when it is already safely owned and carries a valid, safely owned `CACHEDIR.TAG`; an untagged pre-existing directory is rejected even when empty.

The target's parent must already exist; `--init` does not create missing ancestor directories, so create the parent yourself first (for example `mkdir -m 700 -p /scratch/$USER`). degu resolves the target one component at a time and requires every directory it descends into — each lexical ancestor and each directory a followed symlink resolves through — to be a namespace that grants no foreign mutation authority, so no other user can rename a component or re-point a symlink to redirect the target. A namespace qualifies when it is owned by you or root and is not group- or other-writable unless it is sticky (as `/tmp` is); under a sticky parent each traversed entry must additionally be owned by you or root. Intermediate symlinks are permitted only when degu can authenticate both the symlink's own binding and its complete resolved target chain this way, which admits root-managed system links (`/var`, `/tmp`) and admin- or user-managed scratch links while refusing anything reachable through a group-writable, non-sticky directory.

`--init` guarantees ownership and modes only at initialization time. Cache tools you run later create their own descendants under your ambient umask, so with `umask 002` or `007` a tool that requests broad permissions typically leaves group-writable descendants (`0775`/`0770`). degu's scan and clean stay conservative about group-writable trees, so such a populated cache is reported but not eligible for cleaning until a scoped cooperative-group trust policy lands. `--init` does not by itself make a group-writable relocated cache cleanable.

Initialization is transactional over the filesystem: degu validates the full relocation plan before creating anything, and on any failure through the final target-binding re-check it prints no sourceable exports and removes only entries created by that invocation whose recorded identities still match — a rollback failure is reported with every known residual path. Once every root is initialized and the target still resolves to the initialized directory, the transaction commits; if writing the report or script then fails, the completed roots are left in place, since they already form a valid, idempotent state that a re-run reports as already initialized. With `--init --json`, the otherwise unchanged relocation report also includes an `initialization` object listing the newly created and already initialized cache-root paths.

Use `degu <command> --help`, `degu man <command>`, or the corresponding shipped page for the complete command-line reference. Nested pages use the full command path, such as `degu man trash purge`.
