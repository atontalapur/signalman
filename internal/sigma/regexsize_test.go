package sigma

import (
	"errors"
	"strings"
	"testing"

	"github.com/atontalapur/signalman/internal/sigma/match"
)

func regexRule(pattern string) []byte {
	return []byte("title: regex size\n" +
		"id: 1f1a1f1a-0001-4000-8000-0000000000c7\n" +
		"level: low\n" +
		"logsource:\n  product: windows\n  category: process_creation\n" +
		"detection:\n  sel:\n    CommandLine|re: '" + pattern + "'\n  condition: sel\n")
}

// Go's regexp runs in time linear in the input, but the constant is the
// compiled program: a 13 byte pattern compiles to 2003 instructions and
// costs about a second on one 64 KiB value. The loader refuses a program
// over the cap. The test reads the rejection, never a clock.
func TestLoadRuleRefusesARegexOverTheProgramCap(t *testing.T) {
	tax := loadTax(t)
	for _, pattern := range []string{`(?:a?){1000}b`, strings.Repeat(`(?:a?){1000}`, 10) + `b`} {
		r, lerr := LoadRuleBytes("re.yml", regexRule(pattern), tax)
		if lerr == nil {
			t.Fatalf("%s loaded as rule %s", pattern, r.ID)
		}
		if lerr.Code != CodeModifier || lerr.RuleID != "1f1a1f1a-0001-4000-8000-0000000000c7" ||
			!strings.Contains(lerr.Reason, "instructions") || !strings.Contains(lerr.Reason, "CommandLine|re") {
			t.Errorf("%s: got %v, want a modifier error naming the field and the program size", pattern, lerr)
		}
		if !errors.Is(lerr, match.ErrUnsupportedModifier) {
			t.Errorf("%s: the error does not wrap ErrUnsupportedModifier: %v", pattern, lerr)
		}
	}
}

// The largest pattern in the SigmaHQ corpus is .{1000,}, 1003 instructions.
// It and the other large ones there must keep loading.
func TestLoadRuleAcceptsTheLargestCorpusRegexes(t *testing.T) {
	tax := loadTax(t)
	for _, pattern := range []string{`.{1000,}`, `(.){200,}`, `(Get-Item|gci|Get-ChildItem).{1,64}-Path.{1,64}\\(currentcontrolset\\services|run)`} {
		if _, lerr := LoadRuleBytes("re.yml", regexRule(pattern), tax); lerr != nil {
			t.Errorf("%s: %v", pattern, lerr)
		}
	}
}
