package corpustest

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMissingCorpusFailsUnderCI(t *testing.T) {
	with, without, override := t.TempDir(), t.TempDir(), t.TempDir()
	for _, dir := range []string{filepath.Join(with, "corpora", "sigmahq", "rules"), filepath.Join(override, "rules")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	found := filepath.Join(with, "corpora", "sigmahq", "rules")
	cases := []struct {
		name     string
		root     string
		elem     string
		env      map[string]string
		path     string
		mustFail bool
	}{
		{"present", with, "rules", nil, found, false},
		{"present under CI", with, "rules", map[string]string{"CI": "true"}, found, false},
		{"absent locally", without, "rules", nil, "", false},
		{"absent under CI", without, "rules", map[string]string{"CI": "true"}, "", true},
		{"partial locally", with, "regression_data", nil, "", false},
		{"partial under CI", with, "regression_data", map[string]string{"CI": "true"}, "", true},
		{"override", without, "rules", map[string]string{"SIGNALMAN_CORPUS": override, "CI": "true"}, filepath.Join(override, "rules"), false},
		{"relative override starts at the module root", with, "rules", map[string]string{"SIGNALMAN_CORPUS": filepath.Join("corpora", "sigmahq")}, found, false},
		{"override wins over the default", with, "rules", map[string]string{"SIGNALMAN_CORPUS": without, "CI": "true"}, "", true},
	}
	for _, c := range cases {
		path, reason, fatal := lookup(func(k string) string { return c.env[k] }, c.root, c.elem)
		if path != c.path || (reason != "") != (c.path == "") || fatal != c.mustFail {
			t.Errorf("%s: got (%q, %q, %v)", c.name, path, reason, fatal)
		}
	}
}

func TestModuleRootHoldsGoMod(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "internal", "corpustest")); err != nil {
		t.Fatalf("module root %s: %v", root, err)
	}
}
