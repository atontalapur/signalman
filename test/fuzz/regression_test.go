package fuzz

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/atontalapur/signalman/internal/broker"
	"github.com/atontalapur/signalman/internal/engine/v1"
	"github.com/atontalapur/signalman/internal/engine/v2"
	"github.com/atontalapur/signalman/internal/event"
	"github.com/atontalapur/signalman/internal/obs"
	"github.com/atontalapur/signalman/internal/pipe"
	"github.com/atontalapur/signalman/internal/sigma"
	"github.com/atontalapur/signalman/internal/sigma/ast"
)

// regressionCorpus is the SigmaHQ clone. Its regression_data tree holds real
// Windows events, each tied to the rule that must match it, and it is the
// only ground truth for a taxonomy entry that does not come from reading
// the same documentation that produced the entry.
var regressionCorpus = filepath.Join("..", "..", "corpora", "sigmahq")

// liveTrees are the rule trees the acceptance count covers.
var liveTrees = []string{"rules", "rules-emerging-threats", "rules-threat-hunting", "rules-compliance"}

type regressionInfo struct {
	Rules []struct {
		ID string `yaml:"id"`
	} `yaml:"rule_metadata"`
	Tests []struct {
		Name       string `yaml:"name"`
		Type       string `yaml:"type"`
		Path       string `yaml:"path"`
		MatchCount *int   `yaml:"match_count"`
	} `yaml:"regression_tests_info"`
}

// ruleIndex maps every live corpus rule id to its file.
func ruleIndex(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, tree := range liveTrees {
		err := filepath.WalkDir(filepath.Join(regressionCorpus, tree), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(p) != ".yml" {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			var doc struct {
				ID string `yaml:"id"`
			}
			if yaml.Unmarshal(b, &doc) == nil && doc.ID != "" {
				out[strings.ToLower(doc.ID)] = p
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// evtxEvents reads the JSON rendering of an EVTX sample: one or more
// concatenated objects in the shape evtx_dump writes.
func evtxEvents(path string) ([]map[string]any, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out []map[string]any
	for {
		var obj map[string]any
		if err := dec.Decode(&obj); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		out = append(out, obj)
	}
}

// sigmaFields flattens one EVTX record into the field names a Sigma rule
// writes: EventID, Channel, Provider_Name and Computer from System, and
// every EventData or UserData leaf under its own name. This is the event
// the oracle sees. ok is false when the record carries a value the bridge
// cannot express (a list, or a number that is not an integer).
func sigmaFields(obj map[string]any) (Fields, bool) {
	ev, _ := obj["Event"].(map[string]any)
	if ev == nil {
		return nil, false
	}
	out := Fields{}
	ok := true
	put := func(name string, v any) {
		switch v := v.(type) {
		case string:
			out[name] = v
		case json.Number:
			n, err := v.Int64()
			if err != nil {
				ok = false
				return
			}
			out[name] = n
		case nil:
			out[name] = nil
		default:
			ok = false
		}
	}
	sys, _ := ev["System"].(map[string]any)
	// EventID is a bare number, or an object with the number under #text
	// when the record carries qualifiers.
	switch id := sys["EventID"].(type) {
	case map[string]any:
		put("EventID", id["#text"])
	default:
		put("EventID", id)
	}
	put("Channel", sys["Channel"])
	put("Computer", sys["Computer"])
	if prov, _ := sys["Provider"].(map[string]any); prov != nil {
		if attrs, _ := prov["#attributes"].(map[string]any); attrs != nil {
			put("Provider_Name", attrs["Name"])
		}
	}
	var leaves func(m map[string]any)
	leaves = func(m map[string]any) {
		for k, v := range m {
			if k == "#attributes" {
				continue
			}
			if sub, isMap := v.(map[string]any); isMap {
				leaves(sub)
				continue
			}
			put(k, v)
		}
	}
	for _, sect := range []string{"EventData", "UserData"} {
		if m, _ := ev[sect].(map[string]any); m != nil {
			leaves(m)
		}
	}
	return out, ok
}

// wireEvent sends the same record through the pipeline's own normalizer,
// as a producer would: a JSON object in which the event id is spelled
// event_id, as in every fixture and corpus file in this repository, and
// everything else keeps the name the source gave it. The normalizer folds
// field-name case onto the taxonomy's spelling, so a rule field that only
// survives because the test skipped that step would be caught here. Nothing
// stamps the taxonomy's match criteria on the event: the logsource test and
// the field renames are both under test.
func wireEvent(t *testing.T, n *pipe.Normalizer, f Fields) *event.Event {
	t.Helper()
	wire := make(map[string]any, len(f)+1)
	for k, v := range f {
		if k == "EventID" {
			k = "event_id"
		}
		wire[k] = v
	}
	wire["event_time"] = "2026-01-01T00:00:00Z"
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	it := &pipe.Item{
		Rec:   broker.Record{Value: raw},
		Event: &event.Event{Source: "sysmon", Raw: raw},
	}
	n.Normalize(it)
	if it.Drop != nil {
		t.Fatalf("normalizer dropped a regression event: %s %s", it.Drop.Reason, it.Drop.Detail)
	}
	return it.Event
}

// boolGapRules are the rules whose disagreement with the oracle is the
// boolean gap in KNOWN_DIVERGENCES.md. A rule joins this list by hand, after
// its sample has been read, so a new disagreement is never excused only
// because the rule holds a boolean somewhere.
var boolGapRules = map[string]bool{
	"e54279c7-4910-4e2c-902c-c56a25b549f6": true,
}

// readsBool reports whether the rule compares a field with a YAML boolean.
// The oracle cannot answer those: see KNOWN_DIVERGENCES.md.
func readsBool(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.And:
		for _, c := range n.Children {
			if readsBool(c) {
				return true
			}
		}
	case *ast.Or:
		for _, c := range n.Children {
			if readsBool(c) {
				return true
			}
		}
	case *ast.Not:
		return readsBool(n.Child)
	case *ast.Pred:
		for _, v := range n.Vals {
			if v.Kind == event.KindBool {
				return true
			}
		}
	}
	return false
}

// TestCorpusRegressionEvents checks every loaded corpus rule that has a
// SigmaHQ regression sample three ways: Signalman must match at least as
// many of the sample's events as SigmaHQ says the rule matches, and on
// every event Signalman and pySigma must give the same verdict.
//
// The generative fuzzer cannot do this job. It stamps the taxonomy's match
// criteria on each event, so it never tests whether an entry's channel and
// event id are the right ones, and it only writes process_creation rules.
// Here the events are real and nothing is stamped.
func TestCorpusRegressionEvents(t *testing.T) {
	if testing.Short() {
		t.Skip("corpus regression is not a short test")
	}
	if _, err := os.Stat(filepath.Join(regressionCorpus, "regression_data")); err != nil {
		t.Skip("SigmaHQ corpus not vendored: git clone https://github.com/SigmaHQ/sigma corpora/sigmahq")
	}
	requireOracle(t)
	o, err := StartOracle()
	if err != nil {
		t.Fatalf("oracle would not start: %v", err)
	}
	t.Cleanup(func() { _ = o.Close() })

	tax, err := taxonomy(taxonomyDir)
	if err != nil {
		t.Fatal(err)
	}
	index := ruleIndex(t)
	norm := pipe.NewNormalizer(tax, pipe.NormalizeConfig{}, obs.New(prometheus.NewRegistry()))

	var infos []string
	err = filepath.WalkDir(filepath.Join(regressionCorpus, "regression_data"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Name() == "info.yml" {
			infos = append(infos, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(infos)

	type tally struct{ rules, events, matched, compared, gap, refused int }
	byLogsource := map[string]*tally{}
	unloaded := map[string]int{}
	var total tally

	for _, infoPath := range infos {
		b, err := os.ReadFile(infoPath)
		if err != nil {
			t.Fatal(err)
		}
		var info regressionInfo
		if err := yaml.Unmarshal(b, &info); err != nil {
			t.Fatalf("%s: %v", infoPath, err)
		}
		if len(info.Rules) != 1 || len(info.Tests) == 0 {
			continue // a sample with no test definition asserts nothing
		}
		rulePath, ok := index[strings.ToLower(info.Rules[0].ID)]
		if !ok {
			continue // the rule is not in a live tree
		}
		src, err := os.ReadFile(rulePath)
		if err != nil {
			t.Fatal(err)
		}
		r, lerr := sigma.LoadRuleBytes(rulePath, src, tax)
		if lerr != nil {
			unloaded[lerr.Code]++
			continue
		}
		ls, err := declaredLogSource(src)
		if err != nil {
			t.Fatal(err)
		}
		entry, ok := tax.Resolve(ls)
		if !ok {
			t.Fatalf("%s: rule loaded but logsource %s does not resolve", rulePath, ls)
		}
		tl := byLogsource[ls.String()]
		if tl == nil {
			tl = &tally{}
			byLogsource[ls.String()] = tl
		}
		tl.rules++
		rs := &sigma.RuleSet{Rules: []sigma.Rule{*r}, TaxonomyV: tax.Version}
		eng := v1.New(rs)

		for _, test := range info.Tests {
			sample := filepath.Join(regressionCorpus, strings.TrimSuffix(test.Path, filepath.Ext(test.Path))+".json")
			objs, err := evtxEvents(sample)
			if err != nil {
				t.Fatalf("%s: %v", sample, err)
			}
			matched := 0
			for i, obj := range objs {
				f, ok := sigmaFields(obj)
				if !ok {
					t.Fatalf("%s event %d: a value the bridge cannot carry", sample, i)
				}
				verdicts := eng.Evaluate(wireEvent(t, norm, f))
				if len(verdicts) != 1 {
					t.Fatalf("%s: %d verdicts for one rule", rulePath, len(verdicts))
				}
				got := verdicts[0].Matched
				tl.events++
				if got {
					matched++
				}

				// The oracle has no taxonomy, so it reads the names the
				// rule writes. Where the entry renames one to a different
				// event field, give the oracle that field under the rule's
				// name as well.
				asked := make(Fields, len(f))
				for k, v := range f {
					asked[k] = v
				}
				for ruleName, eventName := range entry.Fields {
					if v, ok := f[eventName]; ok {
						asked[ruleName] = v
					}
				}
				want, res, errP := o.Eval(string(src), asked)
				switch {
				case errors.Is(errP, ErrOracleBroken):
					t.Fatalf("oracle bridge broken on %s: %v", rulePath, errP)
				case errP != nil:
					// Signalman loaded the rule, so an oracle error is
					// an acceptance mismatch unless it is a documented one.
					if !known(nil, errP) {
						t.Errorf("%s: signalman loaded the rule, oracle did not: %v", rulePath, errP)
					}
					tl.refused++
				case got == want:
					tl.compared++
				case readsBool(r.Cond) && boolGapRules[strings.ToLower(info.Rules[0].ID)]:
					// KNOWN_DIVERGENCES.md: the oracle compares a YAML
					// boolean as the integer 1 against a TEXT column.
					tl.gap++
				case missingField(res.Fields, asked):
					// KNOWN_DIVERGENCES.md: SQL answers a comparison
					// against a missing column with NULL, so a negated
					// condition over an absent field differs from Sigma.
					tl.gap++
				default:
					t.Errorf("%s event %d of %s: signalman=%v pysigma=%v", rulePath, i, sample, got, want)
				}
			}
			// SigmaHQ states a count for most samples, and then it is exact:
			// a rule that matches more of the sample than SigmaHQ says is as
			// wrong as one that matches less. A sample with no count only
			// promises that the rule fires on it.
			tl.matched += matched
			switch {
			case test.MatchCount != nil && matched != *test.MatchCount:
				t.Errorf("%s: matched %d of %d events in %s, SigmaHQ expects exactly %d",
					rulePath, matched, len(objs), sample, *test.MatchCount)
			case test.MatchCount == nil && matched == 0:
				t.Errorf("%s: matched none of %d events in %s, SigmaHQ expects a match",
					rulePath, len(objs), sample)
			}
		}
	}

	names := make([]string, 0, len(byLogsource))
	for n := range byLogsource {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		tl := byLogsource[n]
		t.Logf("%-62s rules=%d events=%d matched=%d agree=%d gap=%d refused=%d",
			n, tl.rules, tl.events, tl.matched, tl.compared, tl.gap, tl.refused)
		total.rules += tl.rules
		total.events += tl.events
		total.matched += tl.matched
		total.compared += tl.compared
		total.gap += tl.gap
		total.refused += tl.refused
	}
	t.Logf("total: rules=%d events=%d matched=%d agree=%d gap=%d refused=%d; not loaded %s",
		total.rules, total.events, total.matched, total.compared, total.gap, total.refused, fmt.Sprint(unloaded))
	if total.rules == 0 {
		t.Fatal("no regression sample reached a loaded rule; the test checked nothing")
	}
}

// TestListLogsourceThroughTheNormalizer walks a hand-written event from the
// wire to a verdict for two shipped entries whose criteria are lists. It
// needs neither the corpus nor the oracle, so it runs in CI, where
// TestCorpusRegressionEvents skips.
//
// Value: protects=an event on any channel or event id a shipped list
// criterion names is admitted through the normalizer, and any other gets one
// false verdict; fails_when=the normalizer's decoded value or field spelling
// stops meeting the list matcher, or a member is lost from the entry;
// why_new=the matcher test builds its events by hand and the corpus test
// skips in CI; seam=none; no_claim=pySigma agreement, and entries
// other than registry_event and ps_script.
func TestListLogsourceThroughTheNormalizer(t *testing.T) {
	tax, err := taxonomy(taxonomyDir)
	if err != nil {
		t.Fatal(err)
	}
	norm := pipe.NewNormalizer(tax, pipe.NormalizeConfig{}, obs.New(prometheus.NewRegistry()))
	const (
		sysmon = "Microsoft-Windows-Sysmon/Operational"
		ps     = "Microsoft-Windows-PowerShell/Operational"
		psCore = "PowerShellCore/Operational"
	)
	rule := func(category, field string) string {
		return "title: t\nid: 6f1f3e2a-0f0b-4a52-9d57-3f1c2b7a9e11\nlevel: low\n" +
			"logsource:\n  product: windows\n  category: " + category + "\n" +
			"detection:\n  sel:\n    " + field + "|contains: needle\n  condition: sel\n"
	}
	cases := []struct {
		name     string
		category string
		field    string
		channel  string
		eventID  int64
		want     bool
	}{
		{"registry 12", "registry_event", "TargetObject", sysmon, 12, true},
		{"registry 13", "registry_event", "TargetObject", sysmon, 13, true},
		{"registry 14", "registry_event", "TargetObject", sysmon, 14, true},
		{"registry channel in another case", "registry_event", "TargetObject", strings.ToUpper(sysmon), 13, true},
		{"file event is not a registry event", "registry_event", "TargetObject", sysmon, 11, false},
		{"registry id on another channel", "registry_event", "TargetObject", "Security", 13, false},
		{"script block on Windows PowerShell", "ps_script", "ScriptBlockText", ps, 4104, true},
		{"script block on PowerShell Core", "ps_script", "ScriptBlockText", psCore, 4104, true},
		{"module log is not a script block", "ps_script", "ScriptBlockText", psCore, 4103, false},
		{"script block id on the classic channel", "ps_script", "ScriptBlockText", "Windows PowerShell", 4104, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, lerr := sigma.LoadRuleBytes("r.yml", []byte(rule(c.category, c.field)), tax)
			if lerr != nil {
				t.Fatal(lerr)
			}
			eng := v1.New(&sigma.RuleSet{Rules: []sigma.Rule{*r}, TaxonomyV: tax.Version})
			ev := wireEvent(t, norm, Fields{"EventID": c.eventID, "Channel": c.channel, c.field: "a needle here"})
			verdicts := eng.Evaluate(ev)
			if len(verdicts) != 1 {
				t.Fatalf("%d verdicts for one rule, want exactly one", len(verdicts))
			}
			if verdicts[0].Matched != c.want {
				t.Errorf("matched = %v, want %v", verdicts[0].Matched, c.want)
			}
			// v2 compiles the list criterion into its own logsource
			// predicate and prefilter key, so it is held to v1 here.
			fast := v2.New(&sigma.RuleSet{Rules: []sigma.Rule{*r}, TaxonomyV: tax.Version}).Evaluate(ev)
			if len(fast) != 1 {
				t.Fatalf("v2: %d verdicts for one rule, want exactly one", len(fast))
			}
			if fast[0].Matched != verdicts[0].Matched {
				t.Errorf("v2 matched = %v, v1 matched = %v", fast[0].Matched, verdicts[0].Matched)
			}
		})
	}
}
