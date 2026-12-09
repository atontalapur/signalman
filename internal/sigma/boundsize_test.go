package sigma

import (
	"fmt"
	"strings"
	"testing"

	"github.com/atontalapur/signalman/internal/sigma/ast"
)

const boundSizeHeader = `title: bound size
id: 1f1a1f1a-0001-4000-8000-0000000000b5
level: low
logsource:
  product: windows
  category: process_creation
detection:
`

// A condition can name a selection any number of times, and a YAML alias
// can repeat a selection under many names, so the bound tree is the product
// of the two. These rules are a few kilobytes on disk and bind to tens of
// megabytes; larger ones exhaust memory before the loader returns. The
// loader must refuse them from the sizes alone.
func TestLoadRuleRefusesAConditionThatBindsPastTheLimit(t *testing.T) {
	tax := loadTax(t)

	var aliased strings.Builder
	aliased.WriteString(boundSizeHeader + "  s0: &sel\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&aliased, "    f%d: v\n", i)
	}
	for i := 1; i < 50; i++ {
		fmt.Fprintf(&aliased, "  s%d: *sel\n", i)
	}
	aliased.WriteString("  condition: " + strings.Repeat("all of them and ", 99) + "all of them\n")

	var repeated strings.Builder
	repeated.WriteString(boundSizeHeader + "  sel:\n    CommandLine|contains:\n")
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&repeated, "      - value-%d\n", i)
	}
	repeated.WriteString("  condition: " + strings.Repeat("sel and ", 999) + "sel\n")

	for name, src := range map[string]string{"aliased selections": aliased.String(), "repeated identifier": repeated.String()} {
		t.Run(name, func(t *testing.T) {
			if len(src) > 64<<10 {
				t.Fatalf("the rule is %d bytes; the point is that it is small", len(src))
			}
			r, lerr := LoadRuleBytes("big.yml", []byte(src), tax)
			if lerr == nil {
				t.Fatalf("a %d byte rule loaded with a %d byte bound condition", len(src), len(ast.Canonical(r.Cond)))
			}
			if lerr.Code != CodeCondition || !strings.Contains(lerr.Reason, "over the limit") {
				t.Fatalf("got [%s] %s, want a condition error naming the limit", lerr.Code, lerr.Reason)
			}
		})
	}
}

// The limit is far above anything real: the largest bound condition in the
// SigmaHQ corpus is about 80 KiB. A rule that size must still load.
func TestLoadRuleBindsALargeOrdinaryRule(t *testing.T) {
	tax := loadTax(t)
	var b strings.Builder
	b.WriteString(boundSizeHeader + "  sel:\n    CommandLine|contains:\n")
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&b, "      - value-%d\n", i)
	}
	b.WriteString("  filter:\n    Image|endswith: '\\ok.exe'\n  condition: sel and not filter\n")
	if _, lerr := LoadRuleBytes("large.yml", []byte(b.String()), tax); lerr != nil {
		t.Fatalf("load: %v", lerr)
	}
}
