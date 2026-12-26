"""Tests for fetch_sigmahq.sh.

The script runs git in a directory inside signalman's own repository, so a
mistake there can check SigmaHQ out over signalman. Every test runs a copy of
it inside a throwaway repository, against a local upstream, and checks that
the outer repository did not change.
"""

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).with_name("fetch_sigmahq.sh")
GIT = shutil.which("git")

# Stands in for git and kills the script partway through its checkout: one
# file is on disk, and git's lock is still there.
KILLED_IN_CHECKOUT = """#!/bin/sh
case " $* " in
*" checkout "*)
  mkdir -p "$2/rules"
  echo new > "$2/rules/a.yml"
  touch "$2/.git/index.lock"
  kill -{signal} $PPID
  exit 1 ;;
esac
exec "{git}" "$@"
"""


class FetchSigmaHQ(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_AUTHOR_NAME="t",
            GIT_AUTHOR_EMAIL="t@example.com",
            GIT_COMMITTER_NAME="t",
            GIT_COMMITTER_EMAIL="t@example.com",
        )

        self.upstream = self.tmp / "upstream"
        self.old = self.commit(self.upstream, {"rules/a.yml": "old\n", "rules/b.yml": "b\n"})
        self.pin = self.commit(self.upstream, {"rules/a.yml": "new\n"})

        # The outer repository tracks a path SigmaHQ also has, so a checkout
        # in the wrong place shows.
        self.outer = self.tmp / "outer"
        text = SCRIPT.read_text()
        for name, value in (("repo", self.upstream), ("commit", self.pin)):
            text, n = re.subn(rf"(?m)^{name}=.*$", f"{name}='{value}'", text)
            self.assertEqual(n, 1, f"{name}= line in {SCRIPT.name}")
        self.commit(
            self.outer,
            {"rules/a.yml": "signalman\n", ".gitignore": "corpora/\n", "scripts/fetch_sigmahq.sh": text},
        )
        self.corpus = self.outer / "corpora" / "sigmahq"
        self.before = self.outer_state()

    def git(self, repo, *args):
        return subprocess.run(
            [GIT, "-C", str(repo), *args], env=self.env, check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(self, repo, files):
        repo.mkdir(exist_ok=True)
        self.git(repo, "init", "-q", "-b", "main")
        for name, text in files.items():
            path = repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", "-m", "c")
        return self.git(repo, "rev-parse", "HEAD")

    def outer_state(self):
        return (
            (self.outer / ".git" / "HEAD").read_text(),
            self.git(self.outer, "rev-parse", "HEAD"),
            self.git(self.outer, "status", "--porcelain"),
            self.git(self.outer, "config", "--local", "--list"),
        )

    def fetch(self, **env):
        done = subprocess.run(
            ["bash", str(self.outer / "scripts" / "fetch_sigmahq.sh")],
            env={**self.env, **env},
            cwd=self.outer,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(self.outer_state(), self.before, "the outer repository changed")
        return done

    def fetch_killed_in_checkout(self, signal):
        shim = self.tmp / "bin" / "git"
        shim.parent.mkdir()
        shim.write_text(KILLED_IN_CHECKOUT.format(git=GIT, signal=signal))
        shim.chmod(0o755)
        done = self.fetch(PATH=f"{shim.parent}{os.pathsep}{self.env['PATH']}")
        self.assertNotEqual(done.returncode, 0)

    def assert_fetched(self, done):
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.git(self.corpus, "rev-parse", "--show-toplevel"), str(self.corpus))
        self.assertEqual(self.git(self.corpus, "rev-parse", "HEAD"), self.pin)
        self.assertEqual(self.git(self.corpus, "status", "--porcelain"), "")
        self.assertEqual((self.corpus / "rules" / "a.yml").read_text(), "new\n")
        self.assertEqual((self.corpus / "rules" / "b.yml").read_text(), "b\n")
        self.assert_no_leftovers()

    def assert_no_leftovers(self):
        self.assertLessEqual({p.name for p in self.corpus.parent.glob("*")}, {"sigmahq"})
        self.assertLessEqual({p.name for p in self.corpus.parent.glob(".*")}, set())

    def edit(self, text="edited\n"):
        (self.corpus / "rules" / "a.yml").write_text(text)

    def assert_refused(self, done, text="edited\n"):
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertEqual((self.corpus / "rules" / "a.yml").read_text(), text)
        self.assertIn("rules/a.yml", done.stderr)
        self.assert_no_leftovers()

    def test_first_run(self):
        self.assert_fetched(self.fetch())

    def test_second_run_needs_no_upstream(self):
        self.assert_fetched(self.fetch())
        shutil.rmtree(self.upstream)
        self.assert_fetched(self.fetch())

    def test_failed_fetch_leaves_nothing(self):
        hidden = self.upstream.rename(self.tmp / "hidden")
        self.assertNotEqual(self.fetch().returncode, 0)
        self.assertFalse(self.corpus.exists())
        self.assert_no_leftovers()
        hidden.rename(self.upstream)
        self.assert_fetched(self.fetch())

    def test_empty_git_dir(self):
        (self.corpus / ".git").mkdir(parents=True)
        self.assert_fetched(self.fetch())

    def test_empty_git_dir_beside_a_full_tree(self):
        self.fetch()
        shutil.rmtree(self.corpus / ".git")
        (self.corpus / ".git").mkdir()
        self.assert_fetched(self.fetch())

    def test_missing_head(self):
        self.fetch()
        (self.corpus / ".git" / "HEAD").unlink()
        self.assert_fetched(self.fetch())

    def test_unreadable_head_stops(self):
        self.fetch()
        (self.corpus / ".git" / "HEAD").write_text("garbage\n")
        self.assertNotEqual(self.fetch().returncode, 0)

    def test_inherited_git_dir(self):
        env = {"GIT_DIR": str(self.outer / ".git"), "GIT_WORK_TREE": str(self.outer)}
        self.assert_fetched(self.fetch(**env))
        self.assert_fetched(self.fetch(**env))

    def test_killed_in_first_checkout(self):
        self.fetch_killed_in_checkout("KILL")
        self.assertFalse(self.corpus.exists())
        # Nothing can clean up after SIGKILL, so drop its leftovers here.
        for left in self.corpus.parent.iterdir():
            shutil.rmtree(left)
        self.assert_fetched(self.fetch())

    def test_terminated_in_first_checkout(self):
        self.fetch_killed_in_checkout("TERM")
        self.assertFalse(self.corpus.exists())
        self.assert_no_leftovers()

    def partial_checkout(self, text):
        """What a kill in the first checkout left when it ran in place."""
        self.corpus.mkdir(parents=True)
        self.git(self.corpus, "init", "-q")
        self.git(self.corpus, "fetch", "-q", "--depth", "1", str(self.upstream), self.pin)
        (self.corpus / "rules").mkdir()
        self.edit(text)
        (self.corpus / ".git" / "index.lock").touch()

    def test_partial_checkout_in_place(self):
        self.partial_checkout("new\n")
        self.assert_fetched(self.fetch())

    def test_partial_checkout_with_edits(self):
        self.partial_checkout("edited\n")
        self.assert_refused(self.fetch())

    def test_missing_head_with_a_branch_is_kept(self):
        self.fetch()
        self.git(self.corpus, "branch", "mine")
        (self.corpus / ".git" / "HEAD").unlink()
        done = self.fetch()
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.git(self.corpus, "rev-parse", "mine"), self.pin)

    def test_wrong_commit(self):
        self.corpus.parent.mkdir()
        self.git(self.tmp, "clone", "-q", str(self.upstream), str(self.corpus))
        self.git(self.corpus, "checkout", "-q", "--detach", self.old)
        self.assert_fetched(self.fetch())

    def test_wrong_commit_with_edits(self):
        self.corpus.parent.mkdir()
        self.git(self.tmp, "clone", "-q", str(self.upstream), str(self.corpus))
        self.git(self.corpus, "checkout", "-q", "--detach", self.old)
        self.edit()
        self.assert_refused(self.fetch())
        self.assertEqual(self.git(self.corpus, "rev-parse", "HEAD"), self.old)

    def test_local_edits(self):
        self.fetch()
        self.edit()
        self.assert_refused(self.fetch())

    def test_failing_git_status(self):
        self.fetch()
        self.edit()
        (self.corpus / ".git" / "index").write_text("garbage")
        done = self.fetch()
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertEqual((self.corpus / "rules" / "a.yml").read_text(), "edited\n")


if __name__ == "__main__":
    unittest.main()
