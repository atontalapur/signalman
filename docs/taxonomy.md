# Taxonomy and logsource binding

A Sigma rule names an abstract logsource and abstract field names. Neither
means anything on its own: `process_creation` is not a channel, and `Image`
is not a column. The taxonomy is the versioned config that binds them to a
real event stream.

Files live in `config/taxonomy/*.yml`, one logsource per file:

```yaml
logsource:
  product: windows
  category: process_creation
match:
  channel: Microsoft-Windows-Sysmon/Operational
  event_id: 1
fields:
  Image: Image
  CommandLine: CommandLine
```

- `logsource` is the key a rule resolves against.
- `match` says which events belong to this logsource. It compiles into a
  `LogSourceMatcher`, an AND over the criteria, evaluated with the same
  matchers and the same walker as the rule condition.
  A criterion may be a list, which means any one of its members:
  `event_id: [12, 13, 14]` for `registry_event`, or two channels for
  `ps_script`. It is the same OR a list of values is in a detection. An
  empty list, a member repeated in any case, or a null member is a load
  error.
- `fields` maps the rule's abstract field name to the event's field name.
  Sysmon calls it `Image`; the Security channel calls the same thing
  `NewProcessName`.

## Resolution is exact

All three components of the logsource must agree, and **a blank component is
a value, not a wildcard**. A rule declaring `product: windows, category:
process_creation` resolves to the Sysmon entry. A rule that also declares
`service: security` resolves to a different entry with a different field
mapping. A rule naming a service nobody mapped does not resolve at all and
fails to load with code `no-taxonomy`.

The alternative, treating a blank rule component as "any", was rejected: it
makes resolution depend on which entry the loader happens to reach first, and
a rule silently binding to the wrong channel is exactly the failure mode this
config exists to prevent.

Two files declaring the same logsource is a load error naming both paths, for
the same reason.

## Why the version is hashed into every verdict

`Taxonomy.Version` is `TaxonomyV`: a SHA-256 over every taxonomy file's name
and bytes, read in sorted order, truncated to 16 hex characters. It rides on
every verdict beside `RuleSetV`.

Change `event_id: 1` to `event_id: 2` and no rule has changed, but every rule
bound to that logsource now sees a different slice of the stream. Without a
version in the verdict, that shows up as an unexplained shift in alert
volume, and during the v1-to-v2 cutover it shows up as a digest divergence
with no cause. With it, the two verdict streams carry visibly different
`TaxonomyV` and the comparison is invalid by construction rather than
mysteriously wrong.

Sorted-order reading is what makes the hash reproducible across machines.

## A logsource mismatch is a verdict, not a silence

`LogSourceMatcher` is deliberately separate from the condition tree. When an
event does not belong to a rule's logsource, the engine emits an explicit
`false` verdict without walking the condition. That is the invariant: every
admitted event yields exactly one verdict per enabled rule, or exactly one
drop ledger entry. An absent verdict is never an acceptable answer, because
"no alert" and "never evaluated" have to be distinguishable when a detection
turns out to have been missing.

The zero `LogSourceMatcher` admits every event, which is what an entry with
no match criteria means.

## The wire names a Windows producer must use

The match criteria read `channel` and `event_id`, spelled that way. Rules
write them `Channel` and `EventID`, so every entry added for Windows maps
those two. The three original entries (`sysmon.yml`, `security.yml`,
`network.yml`) do not, and no corpus rule on them reads either field.
`registry_add` and `registry_delete` also test `EventType`, since Sysmon
event 12 covers both, so a producer must send it.
Every other field keeps the name the Windows event gives it, which for
Sysmon and most channels is the name the rule writes.

Windows Defender is the exception: its event data is named with spaces
(`New Value`, `Threat Name`, `Process Name`), and rules write `NewValue`,
`ThreatName`, `ProcessName`. `windows-windefend.yml` and `antivirus.yml`
carry those renames. Three Defender fields that two rules read (`Value`,
`Feature_Name`, `Reason`) have no sample event in the corpus, so their
event-side spelling is unconfirmed and they are left as written.

The normalizer folds field-name case onto the taxonomy's spelling, so two
taxonomy names may not differ only in case. Where two channels do
(`payload` and `Payload`, `processPath` and `ProcessPath`), the entry maps
the rule's spelling to the one the normalizer produces.

## What the case folding costs

The fold is global: it applies to every event, whatever its logsource, and
the taxonomy now names about 200 fields. Four consequences follow.

- The loader refuses a taxonomy in which two names differ only in case, and
  names both files.
- A rule field that no entry maps keeps the rule's spelling. If that
  spelling differs only in case from a taxonomy name (`payload` on a
  logsource that does not map it, when another entry names `Payload`), no
  event carries it. The rule is rejected at load with code `field-case`
  instead of loading and never matching. Fix the spelling or add the mapping.
- An event that carries two keys differing only in case, one of them a
  taxonomy name (`Name` and `name`), becomes one `duplicate-field` drop in
  the ledger. Before the Windows entries this applied to about 14 names.
  Fields of non-Windows sources are respelled the same way (`type` arrives
  as `Type`), which a future entry for those sources has to map.
- Events already stored in ClickHouse keep the spellings of the taxonomy
  they were normalized under, and the events table records no taxonomy
  version. `signalman hunt` compiles rules with the current taxonomy, so a
  hunt over rows written before the name set grew can miss an event whose
  producer wrote a newly folded name in another case. Replay that window's
  raw records through the pipeline before hunting across a taxonomy change.

A match criterion with no value is also a load error. It would otherwise
bind the entry to every event that lacks the field.

## How an entry is checked

An entry that asserts a channel or an event id nobody checked binds rules
to the wrong events and reports nothing. Three tests stand in the way:

- `TestShippedTaxonomyAgreesWithSigmaHQ` compares every Windows entry's
  channels and event ids with `tests/thor.yml` in the pinned corpus, the
  config SigmaHQ's own regression runner binds logsources with.
- `TestCorpusRegressionEvents` (`test/fuzz`) takes each loaded rule that
  has a sample in SigmaHQ's `regression_data`, sends the real event through
  the normalizer and v1, and requires exactly the match count SigmaHQ
  states (or at least one match where it states none). It
  also asks pySigma for a verdict on every event and fails on a difference,
  unless pySigma refuses the rule under a code in
  `test/fuzz/KNOWN_DIVERGENCES.md` or the difference is a gap listed there.
  The counts for the last run are in `docs/corpus-acceptance.md`. Nothing
  stamps the match criteria on the event, so a wrong channel, a wrong event
  id, or a wrong rename fails here. This is how the Defender renames were
  found.
- `TestShippedTaxonomyFieldNamesDoNotCollideOnCase` and
  `TestCorpusRuleFieldsSurviveTheNormalizer` guard the case folding.

A logsource with no binding in `tests/thor.yml` is not added. The list is
in `docs/corpus-acceptance.md`.

## Where this is enforced

- `internal/sigma/taxonomy.go` — loading, hashing, resolution, matcher build
- `internal/sigma/testdata/taxonomy/` — the three-entry fixture the loader tests use
- `internal/sigma/shipped_taxonomy_test.go` — the checks on `config/taxonomy/`
