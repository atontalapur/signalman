# SigmaHQ corpus acceptance

What fraction of the real SigmaHQ corpus this engine loads, and why it
rejects the rest. The point is that the supported subset of Sigma is
**documented rather than discovered**: every rejection has a code, and every
code has a paragraph here saying whether it is intended.

Regenerate with:

```bash
git clone --depth 1 https://github.com/SigmaHQ/sigma corpora/sigmahq
go run ./cmd/corpusaccept -rules corpora/sigmahq/rules
```

`corpora/` is gitignored; the corpus is a third-party clone, not vendored
source.

## Run of 2026-09-21

- Corpus commit `2e8fd89f82d9104c1b30321a307254ddeea17de2`
- Taxonomy `33c005fb8a7c69be` (`config/taxonomy/`, three logsources)
- Rule set `7e799898dbe3e4c3` for the `rules` tree (recomputed on 2026-10-21
  after RuleSetV started covering each rule's logsource test and renamed
  fields; the counts below did not change)

| Tree | Files | Accepted | `aggregation` | `condition` | `modifier` | `missing-id` | `no-taxonomy` |
|---|---|---|---|---|---|---|---|
| `rules` | 3144 | 1236 (39.3%) | 0 | 0 | 1 | 0 | 1907 |
| `rules-emerging-threats` | 473 | 176 (37.2%) | 0 | 0 | 2 | 0 | 295 |
| `rules-threat-hunting` | 140 | 66 (47.1%) | 0 | 0 | 0 | 0 | 74 |
| `rules-compliance` | 3 | 0 | 0 | 0 | 0 | 0 | 3 |
| `deprecated` | 172 | 82 (47.7%) | 1 | 0 | 3 | 0 | 86 |
| `unsupported` | 87 | 4 (4.6%) | 53 | 6 | 0 | 1 | 23 |

Accepted plus rejected equals the file count in every tree. That accounting
is asserted by `TestCorpusEveryRuleIsAcceptedOrRejectedWithAReason`, and it
is the property that matters: there is no third outcome where a rule is
quietly not evaluated.

## Run of 2026-12-08: the taxonomy covers Windows

- Corpus commit `2e8fd89f82d9104c1b30321a307254ddeea17de2`, unchanged
- Taxonomy `d3033188e63aaadc` (`config/taxonomy/`, 61 logsources)
- Rule set `9ec4a58fadb53e7e` for the `rules` tree

| Tree | Files | Accepted before | Accepted | `modifier` | `no-taxonomy` |
|---|---|---|---|---|---|
| `rules` | 3144 | 1236 (39.3%) | 2405 (76.5%) | 1 | 738 |
| `rules-emerging-threats` | 473 | 176 (37.2%) | 321 (67.9%) | 2 | 150 |
| `rules-threat-hunting` | 140 | 66 (47.1%) | 121 (86.4%) | 0 | 19 |
| `rules-compliance` | 3 | 0 | 0 | 0 | 3 |
| Live total | 3760 | 1478 (39.3%) | 2847 (75.7%) | 3 | 910 |

The sections below this one describe the 2026-09-21 run and keep its
numbers. What changed is the taxonomy: 58 entries were added, every one a
Windows logsource (or, for `antivirus`, a category SigmaHQ binds to Windows
Defender events), and the loader accepts a list as a match criterion.

All 913 rejections still carry a code, a rule id, and a line number. Three
are `modifier` (two `expand`, one `fieldref` beside `contains`, as below).
The other 910 are `no-taxonomy`, and each is left unbound on purpose.

### What an entry had to pass

An entry was added only if SigmaHQ's `tests/thor.yml`, at the pinned
commit, binds the same logsource, and the entry's channels and event ids
equal that binding. Then every loaded rule with a sample in SigmaHQ's
`regression_data` was run on its real events: 458 rules, 497 events, 483
matched, every rule reaching the match count SigmaHQ expects. On those
events pySigma gave the same verdict 476 times, refused 20 under codes
already in `KNOWN_DIVERGENCES.md`, and differed once, on a YAML boolean
rule value its SQLite backend cannot compare (recorded there). See
`docs/taxonomy.md`.

What this does not show: 2389 of the 2847 loaded rules have no sample
event, so for them the binding rests on the logsource check and on the
rules of the same logsource that do have samples.

### Logsources left unbound

| Logsource | Rules | Why it is not bound |
|---|---|---|
| product `linux`, category `process_creation` | 144 | endpoint telemetry with no channel/event id; no reference binding or sample events in the corpus |
| category `webserver` | 86 | generic category any vendor can emit; no membership field, and its keyword rules would search every event |
| product `macos`, category `process_creation` | 70 | endpoint telemetry with no channel/event id; no reference binding or sample events in the corpus |
| product `aws`, service `cloudtrail` | 56 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| category `proxy` | 56 | generic category any vendor can emit; no membership field, and its keyword rules would search every event |
| product `linux`, service `auditd` | 54 | syslog or auditd text records; no membership field, and keyword rules would search every event |
| product `azure`, service `auditlogs` | 44 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `azure`, service `activitylogs` | 35 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `opencanary`, category `application` | 24 | application log; no membership field and no admitted source |
| product `okta`, service `okta` | 23 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `azure`, service `signinlogs` | 19 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `azure`, service `riskdetection` | 19 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `linux`, category `file_event` | 18 | endpoint telemetry with no channel/event id; no reference binding or sample events in the corpus |
| product `rpc_firewall`, category `application` | 17 | application log; no membership field and no admitted source |
| product `linux` | 16 | syslog or auditd text records; no membership field, and keyword rules would search every event |
| product `gcp`, service `gcp.audit` | 16 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `github`, service `audit` | 15 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `bitbucket`, service `audit` | 14 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `windows`, category `file_access` | 13 | ETW kernel file provider, not Sysmon; SigmaHQ's THOR config has no binding to check against |
| product `m365`, service `threat_management` | 13 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `cisco`, service `aaa` | 13 | network device log; no membership field and no admitted source |
| category `dns` | 11 | generic category any vendor can emit; no membership field, and its keyword rules would search every event |
| product `kubernetes`, category `application`, service `audit` | 10 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `zeek`, service `smb_files` | 7 | network device log; no membership field and no admitted source |
| product `gcp`, service `google_workspace.admin` | 7 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `fortigate`, service `event` | 7 | network device log; no membership field and no admitted source |
| product `azure`, service `pim` | 7 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `m365`, service `audit` | 6 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `kubernetes`, service `audit` | 6 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `zeek`, service `http` | 5 | network device log; no membership field and no admitted source |
| product `zeek`, service `dns` | 5 | network device log; no membership field and no admitted source |
| product `macos`, category `file_event` | 5 | endpoint telemetry with no channel/event id; no reference binding or sample events in the corpus |
| product `linux`, category `network_connection` | 5 | endpoint telemetry with no channel/event id; no reference binding or sample events in the corpus |
| product `jvm`, category `application` | 5 | application log; no membership field and no admitted source |
| product `zeek`, service `dce_rpc` | 4 | network device log; no membership field and no admitted source |
| product `linux`, service `sshd` | 3 | syslog or auditd text records; no membership field, and keyword rules would search every event |
| product `gcp`, service `google_workspace.login` | 3 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `windows`, category `file_rename` | 2 | ETW kernel file provider, not Sysmon; SigmaHQ's THOR config has no binding to check against |
| product `windows`, service `dns-server` | 2 | channel is not in SigmaHQ's THOR config, so the name would be unchecked |
| product `spring`, category `application` | 2 | application log; no membership field and no admitted source |
| product `qualys` | 2 | application log; no membership field and no admitted source |
| product `onelogin`, service `onelogin.events` | 2 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `linux`, service `syslog` | 2 | syslog or auditd text records; no membership field, and keyword rules would search every event |
| category `firewall` | 2 | generic category any vendor can emit; no membership field, and its keyword rules would search every event |
| service `apache` | 2 | generic category any vendor can emit; no membership field, and its keyword rules would search every event |
| product `zeek`, service `x509` | 1 | network device log; no membership field and no admitted source |
| product `zeek`, service `rdp` | 1 | network device log; no membership field and no admitted source |
| product `zeek`, service `kerberos` | 1 | network device log; no membership field and no admitted source |
| product `windows`, service `microsoft-servicebus-client` | 1 | channel is not in SigmaHQ's THOR config, so the name would be unchecked |
| product `windows`, service `driver-framework` | 1 | channel is not in SigmaHQ's THOR config, so the name would be unchecked |
| product `windows`, service `dns-server-analytic` | 1 | channel is not in SigmaHQ's THOR config, so the name would be unchecked |
| product `windows` | 1 | names no channel, so there is no membership test to write |
| product `velocity`, category `application` | 1 | application log; no membership field and no admitted source |
| product `sql`, category `application` | 1 | application log; no membership field and no admitted source |
| product `ruby_on_rails`, category `application` | 1 | application log; no membership field and no admitted source |
| product `python`, category `application` | 1 | application log; no membership field and no admitted source |
| product `paloalto`, category `file_event`, service `globalprotect` | 1 | network device log; no membership field and no admitted source |
| product `paloalto`, category `appliance`, service `globalprotect` | 1 | network device log; no membership field and no admitted source |
| product `nodejs`, category `application` | 1 | application log; no membership field and no admitted source |
| product `m365`, service `threat_detection` | 1 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `m365`, service `exchange` | 1 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `linux`, service `vsftpd` | 1 | syslog or auditd text records; no membership field, and keyword rules would search every event |
| product `linux`, service `sudo` | 1 | syslog or auditd text records; no membership field, and keyword rules would search every event |
| product `linux`, service `guacamole` | 1 | syslog or auditd text records; no membership field, and keyword rules would search every event |
| product `linux`, service `cron` | 1 | syslog or auditd text records; no membership field, and keyword rules would search every event |
| product `linux`, service `clamav` | 1 | syslog or auditd text records; no membership field, and keyword rules would search every event |
| product `linux`, service `auth` | 1 | syslog or auditd text records; no membership field, and keyword rules would search every event |
| product `juniper`, service `bgp` | 1 | network device log; no membership field and no admitted source |
| product `huawei`, service `bgp` | 1 | network device log; no membership field and no admitted source |
| product `fortios`, service `sslvpnd` | 1 | network device log; no membership field and no admitted source |
| product `django`, category `application` | 1 | application log; no membership field and no admitted source |
| product `cisco`, service `syslog` | 1 | network device log; no membership field and no admitted source |
| product `cisco`, service `ldp` | 1 | network device log; no membership field and no admitted source |
| product `cisco`, service `duo` | 1 | cloud or SaaS audit log; records carry no logsource field and the pipeline admits no such source (CloudTrail aside) |
| product `cisco`, service `bgp` | 1 | network device log; no membership field and no admitted source |
| category `database` | 1 | generic category any vendor can emit; no membership field, and its keyword rules would search every event |
| service `nginx` | 1 | generic category any vendor can emit; no membership field, and its keyword rules would search every event |
| service `netflow` | 1 | network device log; no membership field and no admitted source |

The common reason for the non-Windows rows: an entry needs a membership
test, and those records carry no field like `channel` to test. Binding them
means either an entry that admits every event, which lets their keyword
rules search Windows events, or a new field every producer must stamp.
Neither can be checked against anything in the pinned corpus, which has no
reference binding and no sample events for them.

## Reading the headline number

39.3% is not the interesting figure. Of the 1908 rejections in the `rules`
tree, 1907 are `no-taxonomy`: this deployment's `config/taxonomy/` maps three
logsources (Sysmon and Security process creation, Sysmon network
connection), and the corpus covers dozens, from Okta to Bitbucket to AWS
CloudTrail. Mapping a logsource is a deployment task, not an engine change.

The engine figure is the other column. Across the 3760 live rules in `rules`,
`rules-emerging-threats`, `rules-threat-hunting`, and `rules-compliance`,
**three rules** use something this engine cannot express. Every rule using an
aggregation pipe is in SigmaHQ's own `unsupported/` tree, which is where the
project itself parks them.

Load order is deliberate: everything that decides whether the engine can
express a rule runs before the taxonomy is resolved. A rule with an
aggregation pipe on an unmapped logsource reports `aggregation`, not
`no-taxonomy`. Either way it is rejected, but the code has to measure the
engine rather than the config, or this table would say nothing.

## Per-code commentary

### `no-taxonomy` — 2388 rules in the 2026-09-21 run, intended

The rule declares a logsource `config/taxonomy/` does not bind. Nothing is
wrong with the rule or the engine; this deployment does not ingest that
stream, so there is no field mapping and no membership test to apply.

Closing it is config work: one file per logsource. It is deliberately not
closed wholesale here, because a taxonomy entry asserting a mapping nobody
verified would bind rules to the wrong fields and match silently wrong
things. That is worse than a loud rejection. See `docs/taxonomy.md`.

### `field-case` — 0 rules, a guard

Added with the Windows taxonomy. A rule that reads a field under a spelling
differing only in case from a taxonomy name would load and never match,
because the normalizer renames the event's field (`docs/taxonomy.md`). No
rule in the pinned corpus does this; the code exists for hand-written rules
and for corpus updates.

### `aggregation` — 54 rules, intended and permanent

The condition uses `|`, so the rule needs state across events: `count() > 5
by User`. Every verdict in this engine is a pure function of one event, one
rule set, and one taxonomy, which is what makes the v1-to-v2 equivalence
provable by comparing two digests. Supporting aggregation would mean carrying
windowed state through the cutover and proving that state equivalent too.

This stays a non-goal. The rejection names the rule id and the condition's
line number, so it is actionable as a "this rule will never run here"
statement rather than a mystery. 53 of the 54 are in `unsupported/`.

### `modifier` — 6 rules, two distinct causes

Three rules use `|expand`, pySigma's placeholder modifier
(`Attributes|contains|expand`, `Date|expand`). Placeholders resolve against
an external value list supplied at conversion time, which this engine has no
concept of: a verdict depends on the event, the rule set, and the taxonomy,
and a fourth input would have to be versioned into every verdict to keep that
true. Not planned.

Three rules use `fieldref` beside a comparison
(`userIdentity.arn|fieldref|contains`). pySigma allows it. This engine
rejects it rather than silently picking one of the two operations, which is
the divergence recorded in `docs/modifiers.md`. Supporting it properly means
a `FieldRef` variant per comparison, and it is worth doing if the count grows
past a handful; at three rules, the loud rejection is the better trade.

### `condition` — 6 rules, correct rejections

All six are in `unsupported/`. Four use characters the condition grammar does
not accept (`>` and `%` placeholder syntax, which is aggregation and
placeholder territory). Two reference a selection the detection block does
not define, one directly (`selection2`) and one through a quantifier glob
matching nothing (`selection*`). A rule that references a selection nobody
wrote cannot be evaluated, and guessing at the author's intent is how a
detection ends up matching something other than what it claims.

### `missing-id` — 1 rule, correct rejection

One rule in `unsupported/` has no `id`. Verdicts are keyed on the rule id, so
a rule without one cannot be reported on or compared across engines.

### `detection` and `duplicate-id` — 0 rules

No rule in the corpus has a detection block shape the compiler rejects, and
no two rules share an id.

### `invalid-id` and `level` — 0 rules, correct rejections

A rule id that is not a canonical UUID, or a `level` that is missing or not
one of the five Sigma levels, is rejected because the ClickHouse alerts
table stores both as typed columns. Rerun on 2026-10-21 against the same
corpus commit after these checks were added: every count in the table above
is unchanged and both codes reject nothing, since SigmaHQ requires a UUID id
and a level on every rule.

## Differential fuzzer runs

Loading is not matching, so `test/fuzz` checks the frontend's semantics
against pySigma rather than against another reading of the specification.
How the oracle works, and every difference that is suppressed rather than
fixed, is in `test/fuzz/KNOWN_DIVERGENCES.md`.

Run with `make fuzz-differential FUZZTIME=30m`. It needs the oracle's
virtualenv; without it every case skips and the run proves nothing.

**Executions are not comparisons.** Go reports executions, and an input
neither engine evaluated says nothing about either. The target counts what
each case actually did and `scripts/fuzz_stats.py` sums the per-worker
counters, so the number below is comparisons.

Later runs, including the Plan A gate run after the suppression fixes,
are in `docs/results.md`.

### Run of 2026-09-21

| | 20 min, 2 workers | 30 min, 4 workers |
|---|---|---|
| Executions | 1,989,112 | 5,670,565 |
| Verdicts compared and equal | 755,860 | 2,193,509 |
| Rejected by both engines | 100,150 | 296,839 |
| Landed in a documented gap | 241,997 | 628,122 |
| Never reached both engines | 885,197 | 2,559,675 |
| Oracle timeouts | 0 | 0 |
| Divergences | 0 | 0 |

- pySigma 1.5.1, pySigma-backend-sqlite 1.2.4, Python 3.14.3
- Taxonomy `33c005fb8a7c69be`, the same three logsources as above
- The 30 minute run was killed by the host at 29m29s for memory, with
  nothing found; the 20 minute run ran to completion. Each worker holds an
  interpreter with pySigma loaded, so worker count is a memory budget.

Plan A's gate wants 1e6 executions clean. Both runs clear that by cases
reaching both engines, and the 30 minute run clears it by verdict
comparisons alone. Spec gate G0 wants 1e8, reached on 2026-11-08 by the
manually dispatched 12-shard `g0-fuzz.yml` matrix (`docs/cutover.md`).

### What the fuzzer found

Every divergence it surfaced was on the oracle's side of the bridge. Two
were defects rather than dialect:

- `pySigma-backend-sqlite` converts a negated multi-variant selection to
  `NOT a LIKE x OR a LIKE y` with no parentheses. `NOT` binds tighter than
  `OR`, so the query asks `(NOT a) OR b`.
- pySigma indexes the `base64offset` trim table by the plaintext's character
  count. base64 works on bytes, so the two agree on ASCII and nowhere else.

The rest were SQLite's semantics (`=` is case sensitive, which the oracle
now corrects with `COLLATE NOCASE`), its limits (no NUL in a query, no
expression tree past depth 1000), and the gap between RE2 and Python's regex
engine. One open question came out of it and is carried in `TODOS.md`:
Signalman encodes a wildcard inside an encoded value as a literal byte where
pySigma rejects the rule.

## What this does and does not prove

It proves that the frontend accounts for every file, that its rejections are
attributable, and that the engine's expressive gaps against the real corpus
are three rules wide.

It proves that on the shapes the fuzzer generates, the accepted rules
evaluate the way an independent implementation evaluates them. It does not
prove that for the shapes it does not generate: `cidr`, the numeric
comparisons, `fieldref`, and keyword searches are outside the oracle's
reach, and their coverage is unit tests in `internal/sigma/match`.
