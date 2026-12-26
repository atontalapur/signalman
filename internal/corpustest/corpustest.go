// Package corpustest finds the SigmaHQ corpus for the tests that need it.
// The corpus is a third-party clone under corpora/, which is gitignored:
// `make corpus` fetches it. Only tests import this package.
package corpustest

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Path returns the path of elem inside the SigmaHQ corpus, for example
// Path(t, "tests", "thor.yml"). When it is missing the test skips, and
// fails under CI=true: CI fetches the corpus, so its absence there is a
// broken job, and a test that skips in CI reads green without running.
//
// SIGNALMAN_CORPUS overrides the default, corpora/sigmahq. A relative
// path starts at the module root, not at the package the test runs in.
func Path(tb testing.TB, elem ...string) string {
	tb.Helper()
	root, err := moduleRoot()
	if err != nil {
		tb.Fatal(err)
	}
	path, reason, fatal := lookup(os.Getenv, root, elem...)
	switch {
	case fatal:
		tb.Fatal(reason + " (CI=true, so this is a failure, not a skip)")
	case reason != "":
		tb.Skip(reason)
	}
	return path
}

// lookup resolves elem in the corpus. When it is missing, reason says so,
// and fatal is true under CI.
func lookup(getenv func(string) string, moduleRoot string, elem ...string) (path, reason string, fatal bool) {
	root := getenv("SIGNALMAN_CORPUS")
	if root == "" {
		root = filepath.Join("corpora", "sigmahq")
	}
	if !filepath.IsAbs(root) {
		root = filepath.Join(moduleRoot, root)
	}
	path = filepath.Join(append([]string{root}, elem...)...)
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Sprintf("SigmaHQ corpus not found, run make corpus: %v", err), getenv("CI") == "true"
	}
	return path, "", false
}

// moduleRoot is the nearest parent of the working directory holding go.mod.
// go test runs each test in its package directory, so callers at any depth
// get the same corpus.
func moduleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("no go.mod above the working directory")
		}
		dir = parent
	}
}
