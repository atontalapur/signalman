# Rule loading and structured rejection

A rule either loads or is rejected with a code, a reason, the rule id, and a
line number. There is no third outcome. A rule that is silently skipped is a
missing detection with no signal attached to it, and nobody finds out until
the incident review.

## The pipeline

`sigma.LoadRule(path, tax)` reads the file and calls
`sigma.LoadRuleBytes(path, src, tax)`, which is the real entry point. The
fuzzer and the corpus tools generate rules that never touch the disk.

1. **Decode YAML.** A malformed file is `yaml`.
2. **Require an id.** No id is `missing-id`. Verdicts are keyed on the rule
   id, so a rule without one cannot be reported on. An optional `budget:`
   (matches per 100k events, read by `signalman noise`) must be a finite,
   non-negative number; anything else is `yaml`, with the budget's line.
   The budget is not part of RuleSetV, since it does not change a verdict.
3. **Read the condition.** Sigma allows a single string or a list of strings;
   a list is an OR over the arms. Any other shape is `condition`, with the
   type named. Missing or empty is `condition`.
4. **Compile the detection block.** A bad shape is `detection`; an
   unsupported or contradictory modifier chain is `modifier`. The two are
   told apart with `errors.Is(err, match.ErrUnsupportedModifier)`, never by
   error text: the text is for humans and will change, the code is counted.
   A `|re` pattern that compiles to more than 1100 instructions is
   `modifier` too, naming the field and the size: a regex test costs up to
   the value length times the program size, and the largest pattern in the
   SigmaHQ corpus compiles to 1003. See `docs/modifiers.md`.
5. **Parse each condition arm.** An aggregation pipe is `aggregation`, with
   the phrase "aggregation is not supported" and the condition's line number.
   Anything else the parser rejects is `condition`.
6. **Expand quantifiers and bind names.** `1 of selection_*` becomes an OR
   over the matching selections. A reference to a selection that does not
   exist is `condition`. So is a condition that would bind to more than
   8 MiB of predicates: a condition can name a selection any number of
   times, so a small file could otherwise bind to gigabytes. The largest
   rule in the SigmaHQ corpus binds to about 80 KiB.
7. **Check the id and level.** The id must be a UUID in the 36-character
   8-4-4-4-12 form, hex in either case; anything else, including braces, a
   `urn:uuid:` prefix, or the 32-digit form, is `invalid-id`. The loader
   lowers the hex before anything else reads the id, so the duplicate
   check, RuleSetV, verdicts, and alerts carry one spelling. `level` must
   be one of `informational`, `low`, `medium`, `high`, `critical`, spelled
   that way; missing or anything else is `level`. The ClickHouse alerts
   table stores `rule_id` as a UUID and `severity` as an enum of those five,
   so a rule outside either would load, match, and produce alerts no insert
   can hold. These run after the engine checks so a rule with an
   aggregation pipe and no level still reports `aggregation`.
8. **Resolve the logsource.** No taxonomy entry is `no-taxonomy`. See
   `docs/taxonomy.md` for why resolution is exact. It runs after every
   check above, so the corpus acceptance report measures the engine, not
   this deployment's config.
9. **Substitute the selections** into the condition tree, then **rename
   fields** through the taxonomy mapping. A field with no mapping keeps its
   name, which is what a source that already speaks Sigma field names needs.
   A field that then differs only in case from a taxonomy name is
   `field-case`: the normalizer respells the event's field, so the rule
   could never match. See `docs/taxonomy.md`.

The result carries the bound tree, the logsource matcher, and the sorted list
of fields the rule reads.

## Error codes

| Code | Meaning | Intended? |
|---|---|---|
| `yaml` | The file did not decode | Author error |
| `missing-id` | No `id` field | Author error |
| `invalid-id` | The `id` is not a canonical UUID | Author error; the alerts table keys on a UUID |
| `level` | `level` missing or not one of the five Sigma levels | Author error; the alerts table needs a severity |
| `duplicate-id` | Another file already claimed the id | Author error; names both paths |
| `no-taxonomy` | The logsource is not mapped | Expected; a deployment maps what it ingests |
| `field-case` | A field differs only in case from a taxonomy name | Author error; fix the spelling or map the field |
| `condition` | Condition missing, malformed, naming an undefined selection, or binding past the size limit | Author error |
| `detection` | The detection block has a shape the compiler does not accept | Author error |
| `modifier` | Unsupported modifier or an invalid chain | Mostly intended; see `docs/modifiers.md` |
| `aggregation` | The condition uses `|` | Intended and permanent; a non-goal |

The set is closed. A new code needs a paragraph in
`docs/corpus-acceptance.md` saying whether the rejection is intended, so
adding one is a documentation change as well as a code change.

A `detection` or `modifier` rejection keeps its cause in `LoadError.Err`, and
`LoadError` unwraps to it. A caller that needs finer detail than the code,
such as telling an RE2 syntax error from other detection errors, uses
`errors.As` with a `*syntax.Error` target on the cause. `Reason` quotes the rule's
values, so matching on its text is matching on author input; the
differential fuzzer in `test/fuzz` relies on this.

## Why aggregation is rejected rather than ignored

A correlation or aggregation rule needs state across events. Everything else
in this engine is a pure function of one event, one rule set, and one
taxonomy, which is what makes the v1-to-v2 equivalence provable by comparing
two digests. Supporting aggregation would mean carrying windowed state
through the cutover and proving that state equivalent too. It stays a
non-goal, so the rule is rejected at load with its id and the line, and the
count shows up in the acceptance report.

## RuleSetV

`LoadRuleSet(dir, tax)` walks the directory, loads each file, sorts the
loaded rules by id, and hashes the result. `<rule>.test.yml` fixture files
sit beside their rules and are skipped by the walk (`sigma.IsFixture`).
`LoadRuleFiles(paths, tax)` does the same for an explicit list of files,
which is what the `signalman` CLI hands it. `RuleFiles` builds that list
and dedupes on the absolute path, so one file named both relative and
absolute loads once instead of reporting a false `duplicate-id`. The hash
covers:

- each rule's id,
- `ast.Canonical` of its logsource test (the taxonomy entry's match
  criteria it bound to),
- `ast.Canonical` of its bound, renamed condition tree, and
- the taxonomy version.

These are the two trees an engine evaluates, so hashing them covers
everything that decides a verdict, including anything the loader folds into
them later, without listing rule fields by hand. A predicate is written as
its renamed field, its `Key` (the modifier chain and the typed values
`match.Build` was given), and its description. Without the logsource test
and the renamed field, one rule with and without `service: security`
hashed the same and gave different verdicts.

`Canonical` rather than `String`: every string is written quoted and every
form parenthesized, so a detection value containing a separator cannot
collide with the structure around it and produce the same hash as a
different rule set. The description alone is not enough, since it does not
quote the values it lists.

Sorting by id before hashing is what makes the version independent of
filesystem order. Hashing the taxonomy version in is what makes a taxonomy
edit visible as a rule set change, because the bound tree and the logsource
test both depend on it.

A duplicate id is rejected rather than merged: verdicts are keyed on the rule
id, so two rules sharing one would produce verdicts nobody could attribute.
The first file to claim an id keeps it, which makes the outcome independent
of walk order, and the second gets a `duplicate-id` rejection naming both
paths. Ids are compared after lowering, so `C63673F9-...` and
`c63673f9-...` are the same id: both would otherwise load and write alerts
to the same `(partition, seq, rule_id)` row, and one would vanish when
ClickHouse merges.

## Where this is enforced

- `internal/sigma/rule.go` — decode, validate, bind, rename
- `internal/sigma/ruleset.go` — directory walk, duplicate ids, RuleSetV
- `internal/sigma/testdata/rules*/` — one fixture per outcome
