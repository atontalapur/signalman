# Security review

Reviewed 2026-12-08 at commit `8b0caa4` (`main`). Fixes are on the branch
`security-review`. File and line references are to `8b0caa4`, before the
fixes. N1 and N2 were fixed on 2026-12-09, after the owner decided them.

## Threat model

### What the system is

Three long-running processes and a set of command line tools.

- `signalmand` consumes `events.raw` from Kafka (Redpanda), normalizes each
  record, evaluates it against Sigma rules, and writes `events.norm`,
  `verdicts.v1`, `verdicts.v2`, `alerts` and `drops`.
- `signalman-sink` moves `alerts` (or `events.norm` with `-lane events`) into
  ClickHouse.
- `differ` compares the two verdict topics and writes `divergences`.
- `signalman` (lint, test, explain, noise, bench, gates, hunt), `cutover`,
  `loadgen` and `corpusaccept` are run by an operator or by CI.

### Entry points

| Entry point | Who controls the input |
|---|---|
| `events.raw` record value, key (`host_id`) and `source` header | Anything that can log to a monitored host or produce to the topic. Field values such as command lines are attacker-controlled. |
| Rule files (`-rules`, `rules/`), fixture files (`*.test.yml`) | Rule authors. In CI (`rules.yml`) these come from a pull request, including one from a fork. |
| Taxonomy files, rollout file, CLI flags, `SIGNALMAN_CLICKHOUSE_DSN` | The operator. |
| `/metrics` on ports 9464, 9465, 9466, 9467 | Anyone who can reach the port: the local machine by default since N2, the network before it or with a wider `-metrics-addr`. Read only, no request body is used. |
| Internal topics (`alerts`, `events.norm`, `verdicts.*`, `drops`) read back by the sink, differ and audit | Anyone who can produce to Kafka. |
| Event and corpus files given to `explain`, `noise`, `gates`, `loadgen` | The analyst, but the content is captured events. |
| Prometheus HTTP API responses read by `cutover` | The Prometheus server named by `-prom`. |
| `docs/backlog.yml` and `JIRA_*` environment read by `scripts/jira_sync.py` | The owner. |
| Workflow inputs, PR titles, bodies and file names in `.github/workflows` | Pull request authors. |

### Trust boundaries

1. Event producer to pipeline. Crossed at `pipe.Ingest.Admit` and
   `pipe.Normalizer`. Everything past it treats the record as hostile: size,
   depth, value length, UTF-8, duplicate keys and the source header are
   checked, and a normalizer panic becomes a drop entry.
2. Rule author to engine. Crossed at `sigma.LoadRuleBytes`. A rule is
   reviewed text, but in the rule gates job it is PR input run on a CI
   runner with a read-only token.
3. Pipeline to ClickHouse. Rows go through batch appends (bound values).
   The retro-hunt builds SQL text from a rule; `internal/backend/ch` writes
   rule values only as a closed character set or hex, and no rule text is
   ever an identifier.
4. Processes to Kafka and ClickHouse. No boundary is enforced in code: the
   Kafka client has no TLS or SASL, and ClickHouse auth is whatever the DSN
   carries.
5. Tool output to the analyst's terminal or a PR comment. Event and rule
   text is quoted into both.

### Authentication and authorization

There is none inside the project. `/metrics` is unauthenticated and binds
to loopback by default (N2). Kafka
connections are plaintext and unauthenticated. ClickHouse uses the user and
password in the DSN, which defaults to the compose credentials. Access
control is expected from the network. GitHub workflows use the default
token with `contents: read`, except `release.yml` (contents and packages
write, on a tag on `main`) and the `comment` job in `rules.yml`
(pull-requests write, no checkout, same-repo PRs only).

### Data stores

- Kafka topics. `events.raw`, `events.norm`, `alerts` and `drops` hold raw
  event bytes, which can include whatever the source logged.
- ClickHouse `signalman.alerts` and `signalman.events`, 90 day TTL.
- Consumer group offsets and the differ's checkpoint metadata in Kafka.
- Local files: rules, taxonomy, the rollout file, `docs/cutover.md` (written
  by `cutover check -record`), `docs/jira-map.json`.

### External calls

- Kafka brokers (`-brokers`) and ClickHouse (`-clickhouse`).
- Prometheus HTTP API from `cutover` (`-prom`).
- Jira Cloud REST API from `scripts/jira_sync.py`.
- `go test` from `cutover check -go-test`, `git rev-parse` from
  `corpusaccept`, the pySigma oracle from `test/fuzz`. All with fixed
  argument lists, no shell.

### How untrusted input moves

- Event: Kafka record, `Admit`, `Normalize` (limits, flatten, rename), engine
  evaluation (wildcard matcher and Go `regexp` over field values), then JSON
  records to output topics, then ClickHouse batch inserts. The raw bytes are
  carried to `events.norm`, `alerts`, `drops` and both tables.
- Rule: file, `yaml.Unmarshal`, detection compile, condition parse, expand,
  bind, rename. The bound tree is evaluated per event, hashed into RuleSetV,
  compiled by v2, and compiled to SQL by `signalman hunt`. Rule text also
  reaches log lines, explain output and the gates report.

## Findings

| ID | Severity | Title | Location | Status |
|---|---|---|---|---|
| F1 | high | Go standard library `net/http` server crash, GO-2026-6859 | `go.mod:5` | fixed |
| F2 | medium | A small rule file binds to an unbounded condition tree and exhausts memory at load | `internal/sigma/rule.go:217` | fixed |
| F3 | medium | Compose stack publishes ClickHouse, Redpanda, Prometheus and Grafana on every interface | `deploy/docker-compose.yml:25,74,75,105,126` | fixed |
| F4 | low | Alert lane writes an unchecked table name into its INSERT statement | `internal/pipe/chsink/clickhouse.go:148` | fixed |
| F5 | low | `explain` and `noise` write terminal control characters from events and rules | `internal/explain/explain.go:263`, `cmd/signalman/noise.go:72` | fixed |
| F6 | low | `jira_sync.py` sends the API token over plain http and to redirect targets | `scripts/jira_sync.py:55,75` | fixed |
| F7 | low | Oracle lockfile pins a certifi with a distrusted root, PYSEC-2026-4320 | `test/fuzz/requirements.txt:3` | fixed |
| N1 | medium | Regex evaluation cost is not bounded at rule load | `internal/sigma/match/string.go:81` | fixed |
| N2 | medium | `/metrics` listens on every interface with no authentication | `cmd/signalmand/main.go:107`, `cmd/signalman-sink/main.go:101`, `cmd/differ/main.go:56` | fixed |
| N3 | medium | No TLS or authentication option for Kafka; default ClickHouse DSN carries the compose password | `internal/broker/kafka/kafka.go:52`, `internal/backend/ch/schema.go:48` | needs a human look |
| N4 | low | A symlinked rule directory loads no rules and reports nothing | `internal/sigma/ruleset.go:98` | needs a human look |
| N5 | low | diskcache 5.6.3 in the oracle lockfile, PYSEC-2026-2447, no fixed release | `test/fuzz/requirements.txt:183` | accepted risk |
| N6 | low | Container images and one CI `pip install` are pinned by tag or version, not digest or hash | `deploy/Dockerfile:4`, `deploy/docker-compose.yml`, `.github/workflows/ci.yml:114` | needs a human look |

### F1. net/http server crash in go1.27.3 (high)

Impact. The advisory describes an HTTP/1 server crash from a
`MaxBytesReader` header race. `signalmand`, `signalman-sink` and `differ`
each run an `http.Server` for `/metrics` on all interfaces with no
authentication, so the affected code is reachable by anyone who can reach
the port. A crash stops the process.

Evidence. `make check` failed at baseline: `govulncheck` v1.8.0 reported
GO-2026-6859, found in `net/http@go1.27.3`, fixed in `go1.27.4`, with
symbol-level traces including `cmd/signalmand/main.go:214` calling
`http.Server.ListenAndServe`. The crash itself was not triggered; the
severity is the advisory's, and the evidence is the reachability trace.
After the fix `govulncheck` reports no vulnerabilities and `make check`
passes. `govulncheck` in `make check` is the regression test.

Fix. `b6b0dae`: `toolchain go1.27.4` in `go.mod`. CI reads the Go version
from `go.mod`.

Update, 2026-12-12. `govulncheck` reported four more standard-library
advisories against go1.27.4 (GO-2026-7052, GO-2026-7051, GO-2026-7049 in
`net/http`, GO-2026-7038 in `encoding/json`), all fixed in go1.27.5. The
toolchain line is now `go1.27.5` and `make check` passes again. None of
the four was triggered.

### F2. Unbounded condition binding at rule load (medium)

Impact. A condition may name a selection any number of times, a quantifier
(`all of them`) names many at once, and a YAML alias repeats one selection
under many names. Binding substituted every reference, so the bound tree
was the product of the condition and the detection block. `rename`,
`ast.Canonical` (for RuleSetV) and the v2 compiler then each walked the
product. A rule of a few kilobytes costs hundreds of megabytes; scaling the
same shape to about 30 KB needs tens of gigabytes. The loader runs in
`signalmand` at startup and on SIGHUP, so one such rule in the rule
directory kills the daemon, and it dies again on restart. The rule gates
job runs the same loader on PR input.

Evidence. `TestLoadRuleRefusesAConditionThatBindsPastTheLimit` in
`internal/sigma/boundsize_test.go`. Before the fix it failed with "a 4629
byte rule loaded with a 54930605 byte bound condition" (aliased
selections) and "a 45072 byte rule loaded with a 73852005 byte bound
condition" (one selection named 1000 times). A separate probe measured
444 MB allocated for a 6220 byte rule.

Fix. `4fb8b14`. The loader sums the canonical size of what each parsed
condition arm will substitute, before `Expand` and `bind` build anything,
and rejects the rule with the existing code `condition` past 8 MiB. The
largest bound condition among the 1,585 SigmaHQ rules that load here is
80,165 bytes. `TestLoadRuleBindsALargeOrdinaryRule` holds a 5,000 value
rule to still loading. `docs/rule-loading.md` states the limit.

### F3. Compose stack reachable from the network (medium)

Impact. `deploy/docker-compose.yml` published `19092`, `8123`, `9000`,
`9090` and `3000` with a bare host port, which Docker binds on `0.0.0.0`
and which bypasses most host firewalls. ClickHouse there accepts the
`signalman`/`signalman` password from the file with access management on,
Redpanda and Prometheus accept anyone, and Grafana admits anonymous
viewers. On a shared network, anyone could read stored events and alerts,
produce forged events, or drop tables.

Evidence. `TestComposePublishesPortsOnLoopbackOnly` in
`internal/obs/deploy_test.go` failed on all five ports before the fix.
`docker compose -f deploy/docker-compose.yml config` showed no `host_ip`
for any of them before and `host_ip: 127.0.0.1` for all five after. With
the fixed file, a started stack listed `127.0.0.1:9000->9000/tcp`.

Fix. `3a2a711`. Each port names `127.0.0.1`, as
`docker-compose.multibroker.yml` already did. Every document and test in
the repository reaches the stack through `localhost`, and Prometheus
scrapes the host outbound, so nothing else changes. What a user would
notice: the stack is no longer reachable from another machine.

### F4. Unchecked table name in the alert lane (low)

Impact. `chsink.Open` built `"INSERT INTO " + table + " (...)"` from the
`-table` flag with no check, while the events lane (`OpenEvents`) and the
retro-hunt already refuse anything but `database.table` or `table`. The
flag is the operator's, so this is not reachable by an outsider; it is an
identifier concatenated into SQL with no validation, in the one place that
missed the check its siblings have.

Evidence. `TestOpenRefusesATableNameThatIsNotAnIdentifier` in
`internal/pipe/chsink/table_test.go`. Before the fix, `Open` accepted
`alerts; DROP TABLE signalman.alerts` and went on to parse the DSN. The
statement was not run against a server.

Fix. `07a508e`. `Open` calls `ch.CheckTable` before it dials. What a user
would notice: a `-table` value with characters outside letters, digits,
underscore and one dot is refused at startup.

### F5. Terminal control characters in tool output (low)

Impact. `signalman explain` escaped C0 controls in event values only. The
C1 range passed through: U+009B is CSI and U+009D is OSC on terminals that
honor C1 in UTF-8 (xterm does). A logged command line could clear the
screen, move the cursor or set the window title for the analyst reading
the explanation. The rule's title and detection text were written raw, ESC
included. `signalman noise` printed raw event JSON, in which DEL and C1
need no escape.

Evidence. `TestRenderWritesNoTerminalControls` in
`internal/explain/explain_test.go` failed with "output holds control
character U+001B", and its output showed U+009B, U+009D and U+009C from
the event unescaped. `TestNoiseSamplesHoldNoTerminalControls` in
`cmd/signalman/noise_test.go` failed with the raw U+009B and DEL in the
sample line.

Fix. `9d1808b`. `explain.Escape` covers DEL and C1. `Render` applies it to
every label, value and the header; `noise` applies it to sample lines.
Load error messages printed by `lint` and `gates` still quote rule text;
most use `%q`, and the gates report puts them in fenced blocks.

### F6. Jira token sent in clear text and to redirect targets (low)

Impact. `jira_sync.py` adds a Basic Authorization header (email and API
token) to every request to whatever `JIRA_SITE` names. With an `http://`
site the token crosses the network in clear text. Python's `urllib` also
copies every header onto the request it follows a redirect with, so a
redirect to another host hands that host the token.

Evidence. Reproduced against two HTTP servers on `127.0.0.1` with a dummy
token: the first received `Authorization: Basic ...` over plain http, then
answered 302 to the second (another host name and port), which received
the same header. After the fix the constructor refuses the http site, and
with the check bypassed the redirect is refused and the second server sees
no request. `scripts/test_jira_sync.py` (4 tests) failed before the fix
and passes after. The script was not run against Jira.

Fix. `c86c2f9`. `JIRA_SITE` must be an `https://` URL. A redirect that
changes scheme, host or port is refused. Not exercised against a real
Jira site; if Atlassian redirects API calls across origins, the sync will
stop with "redirect to another origin refused".

### F7. certifi in the oracle lockfile (low)

Impact. certifi 2026.7.22 trusts the emSign roots, whose intermediates
have compromised keys (PYSEC-2026-4320). The pySigma oracle opens no TLS
connection, so nothing here was exposed. Fixed so the audit shows only
what has no fix.

Evidence. `pip-audit` 2.10.1 on `test/fuzz/requirements.txt` reported it
before and no longer does. A fresh venv installed from the edited file
with `--require-hashes`; the oracle's 48 Python tests and `make check`
pass on it.

Fix. `290ab7f`. Only the certifi version and its two hashes change.

### N1. Regex cost is input times program size, with no cap (medium)

Impact. Go's `regexp` is linear in the input for a fixed pattern, but the
constant is the compiled program size, and `compileRegex` accepted any
pattern Go accepts. A rule with a large program stalls a match worker on
every crafted event, and field values like command lines are
attacker-controlled. The pipeline lags and does not drop, so the effect is
delayed detection.

Evidence. Measured with `regexp.Compile` and `MatchString`, which is what
`match.compileRegex` and `regexMatcher` call, against a 64 KiB value of
`a`. This was measured on the regexp calls, not through a running
pipeline.

| Pattern | Program | Match time |
|---|---|---|
| `(?:a?){1000}b` (13 bytes) | 2003 instructions | 0.94 s |
| the same repeated 10 times (121 bytes) | 20003 | 11.8 s |
| repeated 50 times (601 bytes) | not measured | 53 s |

Before the fix `TestLoadRuleRefusesARegexOverTheProgramCap` failed with
"`(?:a?){1000}b` loaded as rule ...". It reads the rejection and never a
clock.

Choosing the cap. Program size is `len(prog.Inst)` from `regexp/syntax`
with the same parse flags, `Simplify` and `Compile` that `regexp.Compile`
uses. Every `|re` value under `detection` was measured, with `(?i)`
prefixed where the rule has `|i`:

| Rule set | Files | Files with `re` | Patterns | Largest | Median |
|---|---|---|---|---|---|
| SigmaHQ corpus (`corpora`) | 4520 | 127 | 231 | 1003 (`.{1000,}`) | 29 |
| Shipped `rules/` | 21 | 1 | 1 | 22 | 22 |
| `cmd/signalman/testdata` | 6 | 1 | 1 | 13 | 13 |

The next largest corpus patterns are 603 (`(.){200,}`, twice), 569
(twice) and 404. The cap is 1100 instructions, about ten percent above the largest. It
admits `.{1000,}`, which costs about half of what `(?:a?){1000}b` does,
so the worst accepted pattern is still roughly half a second on a 64 KiB
value. A cap below 1003 would reject a real SigmaHQ rule.

The other factor. The normalizer drops an event with a string value over
64 KiB (`MaxValueLen`, `ReasonValueTooLong`), so every value the pipeline
matches is bounded and the cap bounds the product. `event.DecodeJSON`,
used by `explain`, `noise` and fixtures, has no value limit; those read
the analyst's own files.

Fix. `b24bedf`, and `95b8038` for the line number. A pattern over the cap is
a `modifier` load error with the rule id, the line of the field, the field
name and the size, wrapping `match.ErrRegexTooLarge`. Other detection
errors still report line 1. The same 1564 corpus rules and 21 shipped rules
load before and after with the same `RuleSetV` (`7fcf74579d2c7eb7`,
`2eb6db06023ae974`), compared as full lists of ids and rejection codes.
The check runs at load, so a verdict still depends only on the event, the
rule set and the taxonomy. The differential fuzzer lists the budget as a
known divergence, since pySigma has none. What a user notices: a rule
with a regex over 1100 instructions no longer loads.

Left open. The wildcard matcher has the same shape at a smaller scale (a
1,000 character literal against a 64 KiB value took 98 ms) and was
deliberately not changed.

### N2. `/metrics` on every interface, unauthenticated (medium)

Impact. `-metrics-addr` defaulted to `:9464`, `:9465`, `:9467` and
`:9466`, every interface. The endpoints expose rule ids, per-rule match
counts, lag and Go runtime data with no authentication, and any future
`net/http` flaw was reachable from the network (F1 was one). The servers
set `ReadHeaderTimeout` only.

Evidence. Before the fix the four default-address tests failed with
`default -metrics-addr ":9464"` (and the other three), and the timeout
test with `read 0s, write 0s, idle 0s`. The old binaries were not probed
from another host. After the fix `signalman-sink` with default flags
listened on `127.0.0.1:9465`, answered 200 on loopback and refused a
connection on the machine's LAN address.

Fix. `e108fe3`. The defaults are `127.0.0.1:<port>`. The three binaries
share `obs.MetricsServer`, which sets `ReadHeaderTimeout` 5s,
`ReadTimeout` 10s, `WriteTimeout` 30s and `IdleTimeout` 2m, and serves
`/metrics` only: no pprof, expvar or other handler is on the listener,
and a test holds that. A non-loopback `-metrics-addr` still works and
logs a warning.

Scrape path. The compose Prometheus scrapes `host.docker.internal:<port>`,
mapped to `host-gateway`. On Docker Desktop that reaches the host's
loopback: with the stack up and the sink on its default address,
`up{job="signalman-sink"}` was 1. On Linux Docker Engine `host-gateway`
is the bridge gateway, which a loopback listener does not answer, so the
README now says to pass `-metrics-addr` with the gateway address. That
path was not tested; no Linux host was available. No Makefile target or
script starts the binaries, so only README.md and the compose header
changed. `deploy/prometheus` was not edited; the comment at the top of
`prometheus.yml` still says the gateway mapping is enough on Linux.

What a user notices: a Prometheus on another host, or in a container on
Linux, gets connection refused until `-metrics-addr` is set.

## Needs a human look

N3, N4 and N6 are follow-ups: the owner deferred them, and each changes
something a user would notice. N5 is an accepted risk.

### N3. Kafka and ClickHouse transport and credentials (medium)

`kafka.Dial`, `Consume` and `ReadFrom` build clients with no TLS and no
SASL, and there is no flag for either. Anyone who can reach the brokers
can forge events, alerts and verdicts, or write a record the differ stops
on. `ch.ComposeDSN` (`signalman:signalman@localhost:9000`, no TLS) is the
default for `signalman-sink -clickhouse` and the fallback for `signalman
hunt`, so a deployment that forgets the flag connects with the compose
password. TLS for ClickHouse is possible today through the DSN
(`secure=true`).

Proposed fix: add `-tls` and SASL flags (or a config file) for Kafka, and
make `-clickhouse` required outside a dev build. What a user would notice:
new flags, and `signalman-sink` or `hunt` refusing to start without a DSN.

### N4. Symlinked rule directories load nothing, silently (low)

`RuleFiles` uses `filepath.WalkDir`, which does not follow directory
symlinks. Reproduced: `RuleFiles` on a symlink to a directory holding
`sub/a.yml` returns no files and no error, and so does a real directory
holding a symlink to a rule subdirectory. `signalmand` refuses an empty
rule set, so a symlinked root fails closed, but a symlinked subdirectory
drops its rules with no rejection, which the loader otherwise never does.
A symlinked rule file is followed and read; in the rule gates job that
lets a PR make the loader read a runner file, of which a YAML type error
quotes at most 7 characters. The job has a read-only token and no secrets.

Proposed fix: report a directory symlink as an error, or follow it with
loop detection. What a user would notice: a layout that loads (partly)
today would fail to start or load more rules.

### N5. diskcache 5.6.3 (accepted risk)

PYSEC-2026-2447 (CVE-2025-69872): diskcache unpickles its cache, so
someone who can write the cache directory can run code. It comes in
through pySigma, has no fixed release, and is installed only in the test
oracle's venv. Revisit when pySigma or diskcache ships a fix.

### N6. Tag and version pins (low)

`deploy/Dockerfile` uses `gcr.io/distroless/static-debian12:nonroot` and
the compose files use version tags; a tag can be moved. The CI `python`
job runs `pip install ruff==0.16.7 pyyaml==6.0.3` without hashes, while
the oracle install is hash-locked. Proposed fix: pin images by digest and
give the lint tools a hashed requirements file. What a user would notice:
Dependabot PRs for digests.

### Other notes

- `release.yml` grants `contents: write` and `packages: write` to the
  whole job, including the `make check` step, and `actions/checkout` keeps
  the token in `.git/config`. The code is a tag on `main`, so it is
  trusted; splitting the check into a read-only job would narrow it.
- Rule files, fixture files and taxonomy files are read whole with
  `os.ReadFile`. A very large file is the operator's own.
- `jira_sync.py` builds a JQL string from `docs/backlog.yml` titles. The
  file is the owner's.

## Dependency audit

Run 2026-12-08.

| Tool | Scope | Result at `8b0caa4` | Result on `security-review` |
|---|---|---|---|
| `govulncheck` v1.8.0 (`make check`) | 26 modules and the standard library | GO-2026-6859 in `net/http@go1.27.3` | No vulnerabilities found |
| `pip-audit` 2.10.1 | `test/fuzz/requirements.txt` | certifi 2026.7.22 (PYSEC-2026-4320), diskcache 5.6.3 (PYSEC-2026-2447) | diskcache 5.6.3 (PYSEC-2026-2447), no fix available |

The Python under `scripts/` has no requirements file; it uses the standard
library and PyYAML. No Go module needed an upgrade.

## Checked and found clean

- Secrets. `.env` is ignored and was never tracked (`git log --all
  --diff-filter=A -- .env`). A pattern scan over every patch in `git log
  --all` for Atlassian, GitHub, AWS and Slack token shapes and private key
  headers found nothing; the one `JIRA_TOKEN=` in history is the literal
  placeholder `...`. gitleaks is not installed and was not run. The only
  credentials in the tree are the compose `signalman`/`signalman` pair.
- SQL. Inserts use batch appends. The retro-hunt compiler writes rule
  values only through `quote` (a closed character set, otherwise
  `unhex`), numbers through `toInt64('...')`, regexes re-emitted from the
  parse tree as `\x{..}` runes, and no rule text as an identifier.
- Command execution. Three `exec.Command` calls, all with fixed arguments.
  No shell, no template engine. Python uses `yaml.safe_load` only and no
  `shell=True`.
- Deserialization. Go JSON and yaml.v3 into typed structs or scalars.
  `event.DecodeJSON` and the normalizer stop at Go's 10,000 level nesting
  limit (tested to depth 1,000,000) and the normalizer's own depth 8.
  yaml.v3 bounds alias expansion in the decoder; F2 was the part it does
  not cover.
- Event ingestion. Record size (128 KiB), value length (64 KiB), nesting,
  invalid UTF-8, duplicate keys, unknown source headers and metric label
  values are all handled as drops; a normalizer panic is recovered into a
  drop; output records are held under the broker limit. Channels are
  bounded.
- Connection strings in errors. Go's `net/url` redacts the password in
  parse errors (`u:xxxxx@`), checked with malformed DSNs through
  `chsink.Open`.
- SSRF. The only outbound URLs are operator flags (`-prom`) and
  `JIRA_SITE`. The Prometheus client reads at most 64 MiB.
- Path handling. Tools write only to paths given as flags (`--comment`,
  `-doc`, drill files, the rollout file via a sibling temp file). No
  output path is derived from an event or a rule.
- Workflows. Every action is pinned to a commit SHA. No
  `pull_request_target`. PR-controlled text reaches `run` steps only
  through `env`. `rules.yml` runs PR code with a read-only token and
  posts with a separate job that has no checkout. The `g0-fuzz` input is
  validated before use. The gates report puts rule and event text in code
  spans and fenced blocks sized past any backtick run.
- Containers. The image is distroless and runs as `nonroot`.
- `.goreleaser.yaml`. Builds with `CGO_ENABLED=0` and `-trimpath`; no
  secrets beyond the workflow token.

## Test results

- `make check` at `8b0caa4`: gofmt, tidy, vet, build, race tests (26
  packages) and staticcheck passed; `govulncheck` failed on GO-2026-6859.
- `make check` on `security-review`: passes, run after every fix,
  including `b24bedf` and `e108fe3`.
- `make integration` on `security-review` at `e108fe3`, before the line
  number commit `95b8038`: passes (26 packages), against Redpanda and ClickHouse started from
  `deploy/docker-compose.yml` under a separate compose project.
  Prometheus was started for the N2 scrape check. Grafana was not.

## Not verified

- F1's crash was not triggered; see F1.
- F4's statement was not run against a server.
- F6's fix was not run against Jira.
- `make check-alerts` was not run: `promtool` is not installed and
  `deploy/prometheus` was not changed.
- N2 on Linux Docker Engine: the `-metrics-addr` instruction in the README
  was not run there.
- N1 timings are single runs on one machine.
- `ruff` is not installed; the Python lint ran as `uvx ruff@0.16.7 check
  scripts test/fuzz` and passed.
