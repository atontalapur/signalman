# Single entrypoint for the checks CI runs. Keep CI and local in sync by
# adding new checks here, not in the workflow files.

GO_PKGS := ./...
## Per package, and stated so it does not depend on Go's default. It is under
## every CI job's own limit, so a stuck test prints its stacks.
TEST_TIMEOUT ?= 10m
STATICCHECK := honnef.co/go/tools/cmd/staticcheck@v0.8.2
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.8.0

.PHONY: check fmt vet test test-corpus corpus build lint tidy-check fuzz fuzz-differential check-backlog check-python check-alerts integration

## check: everything a PR must pass. Same as the ci workflow's go job.
check: fmt tidy-check vet build test test-corpus lint

fmt:
	@out=$$(gofmt -l . 2>&1) || { echo "$$out"; exit 1; }; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet $(GO_PKGS)

tidy-check:
	go mod tidy -diff

build:
	go build $(GO_PKGS)

## The differential fuzzer skips every case without its oracle, and a fully
## skipped package prints "ok" like any other. Say so, or a green check reads
## as proof of something it never ran. The corpus tests skip the same way
## without corpora/sigmahq; under CI=true both are failures.
CORPUS := $(or $(SIGNALMAN_CORPUS),corpora/sigmahq)
test:
	@[ -x test/fuzz/.venv/bin/python ] || echo "note: test/fuzz oracle venv absent, the pySigma differential tests will SKIP (see README)"
	@[ -d "$(CORPUS)/rules" ] || echo "note: $(CORPUS) absent, the SigmaHQ corpus tests will SKIP (run make corpus)"
	go test -race -count=1 -timeout $(TEST_TIMEOUT) $(GO_PKGS)

## test-corpus: internal/engine/v2 again without the race detector. Its
## corpus tests skip under -race, where they take minutes and show nothing
## more: each evaluates on one goroutine. The allocation test and the
## compile time budget need a build without -race anyway.
test-corpus:
	go test -count=1 -timeout $(TEST_TIMEOUT) ./internal/engine/v2

## corpus: fetch the SigmaHQ corpus into corpora/sigmahq at the commit
## pinned in the script.
corpus:
	scripts/fetch_sigmahq.sh

lint:
	go run $(STATICCHECK) $(GO_PKGS)
	go run $(GOVULNCHECK) $(GO_PKGS)

## check-alerts: validate the Prometheus config and alert rules and run their
## promtool unit tests. Needs promtool on PATH (it ships in the Prometheus
## release archive; CI installs 3.5.0, the compose version). Without it,
## say so locally, and fail when CI=true so CI cannot pass unchecked.
check-alerts:
	@if command -v promtool >/dev/null; then \
	  promtool check config --syntax-only deploy/prometheus/prometheus.yml && \
	  promtool check rules deploy/prometheus/alerts/*.yml && \
	  cd deploy/prometheus && promtool test rules alerts_test.yml alerts_silence_test.yml; \
	elif [ "$$CI" = true ]; then \
	  echo "error: promtool not on PATH and CI=true, alert rules were not checked"; exit 1; \
	else \
	  echo "note: promtool not on PATH, alert rules were not checked"; \
	fi

## integration: needs Redpanda and ClickHouse up (deploy/docker-compose.yml).
## The DSN defaults to the compose server's credentials.
SIGNALMAN_CLICKHOUSE_DSN ?= clickhouse://signalman:signalman@localhost:9000/signalman
integration:
	SIGNALMAN_CLICKHOUSE_DSN='$(SIGNALMAN_CLICKHOUSE_DSN)' go test -race -count=1 -timeout $(TEST_TIMEOUT) -tags integration $(GO_PKGS)

## fuzz: run every Fuzz* target for FUZZTIME each, keep going after a crasher,
## fail at the end. Nightly runs this with 10m.
FUZZTIME ?= 30s
## FuzzAgainstPySigma is left to fuzz-differential, which sums its counters
## and fails a run that compared too little. Run here, it would spend its
## budget with nothing checking what it did.
fuzz:
	@rc=0; for pkg in $$(go list $(GO_PKGS)); do \
	  list=$$(go test -list '^Fuzz' $$pkg) || exit 1; \
	  for f in $$(printf '%s\n' "$$list" | grep '^Fuzz' | grep -vx 'FuzzAgainstPySigma'); do \
	    echo "== $$pkg $$f"; \
	    go test -run '^$$' -fuzz "^$$f\$$" -fuzztime $(FUZZTIME) $$pkg || rc=1; \
	  done; \
	done; exit $$rc

check-backlog:
	python3 scripts/backlog_check.py

check-python:
	python3 -m ruff check scripts test/fuzz
	python3 -m py_compile scripts/*.py test/fuzz/*.py
	cd scripts && python3 -m unittest discover -q -p 'test_*.py'
	@if [ -x test/fuzz/.venv/bin/python ]; then \
	  cd test/fuzz && ./.venv/bin/python -m unittest -q test_pysigma_eval; \
	else \
	  echo "note: test/fuzz oracle venv absent, the oracle's Python tests will not run"; \
	fi

## fuzz-differential: the pySigma differential fuzzer, with the per-worker
## counters summed at the end. Executions are not comparisons: see
## scripts/fuzz_stats.py. Needs test/fuzz/.venv, built from
## test/fuzz/requirements.txt.
## Each worker holds a Python interpreter with pySigma loaded, so worker
## count is a memory budget, not a core count: one per core exhausts a
## laptop long before the time budget runs out.
FUZZSTATS := $(CURDIR)/.fuzzstats
FUZZWORKERS ?= 4
## A run that compares nothing passes every other check. Nightly holds a
## floor; interactive runs default to 0 so a 30s smoke run is not a failure.
FUZZMINCOMPARED ?= 0
## Caps on the share of cases suppressed or timed out. A suppression that
## matches too much turns mismatches into skips while the floor above still
## passes. Unset means no cap; nightly sets both.
FUZZMAXSUPPRESSED ?=
FUZZMAXTIMEOUT ?=
fuzz-differential:
	@rm -rf $(FUZZSTATS) && mkdir -p $(FUZZSTATS)
	SIGNALMAN_FUZZ_STATS=$(FUZZSTATS) go test ./test/fuzz/ \
	  -run '^$$' -fuzz '^FuzzAgainstPySigma$$' -parallel $(FUZZWORKERS) \
	  -fuzztime $(FUZZTIME)
	@python3 scripts/fuzz_stats.py $(FUZZSTATS) --min-compared $(FUZZMINCOMPARED) \
	  $(if $(FUZZMAXSUPPRESSED),--max-suppressed-ratio $(FUZZMAXSUPPRESSED)) \
	  $(if $(FUZZMAXTIMEOUT),--max-timeout-ratio $(FUZZMAXTIMEOUT))
