package ch

import (
	"errors"
	"testing"

	"github.com/atontalapur/signalman/internal/corpustest"
	"github.com/atontalapur/signalman/internal/sigma"
)

// Every rule the frontend loads, from every rule directory in the tree,
// compiles to a safe, deterministic query or is rejected with a known code.
// Loading a rule is the frontend's acceptance; this is the backend's.
func TestEveryLoadedRuleCompiles(t *testing.T) {
	corpus := "corpora/sigmahq/rules"
	sets := []struct{ rules, taxonomy string }{
		{"../../sigma/testdata/rules", "../../sigma/testdata/taxonomy"},
		{"../../engine/v1/testdata/rules", "../../engine/v1/testdata/taxonomy"},
		{"../../engine/v2/testdata/rules", "../../../config/taxonomy"},
		{"../../../rules", "../../../config/taxonomy"},
		{corpus, "../../../config/taxonomy"},
	}
	known := map[string]bool{CodeTooLarge: true}
	for _, s := range sets {
		t.Run(s.rules, func(t *testing.T) {
			dir := s.rules
			if s.rules == corpus {
				if testing.Short() {
					t.Skip("corpus is not a short test")
				}
				dir = corpustest.Path(t, "rules")
			}
			tax, err := sigma.LoadTaxonomy(s.taxonomy)
			if err != nil {
				t.Fatal(err)
			}
			rs, _, err := sigma.LoadRuleSet(dir, tax)
			if err != nil {
				t.Fatal(err)
			}
			compiled := 0
			rejected := map[string]int{}
			for i := range rs.Rules {
				r := &rs.Rules[i]
				sql, err := CompileRule(r)
				if err != nil {
					var rj *Rejection
					if !errors.As(err, &rj) || !known[rj.Code] || rj.RuleID != r.ID || rj.Reason == "" {
						t.Fatalf("%s: unexpected failure %v", r.Path, err)
					}
					rejected[rj.Code]++
					continue
				}
				assertSafeSQL(t, sql)
				again, err := CompileRule(r)
				if err != nil || again != sql {
					t.Fatalf("%s: compile is not deterministic", r.Path)
				}
				compiled++
			}
			if compiled == 0 {
				t.Fatal("no rule compiled")
			}
			t.Logf("%d rules loaded, %d compiled, rejected by the backend %v", len(rs.Rules), compiled, rejected)
		})
	}
}
