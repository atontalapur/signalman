"""Tests for how jira_sync.py handles the API token.

Every request carries the token in a Basic Authorization header, so where
a request may go is the whole of the token's protection. Nothing here opens
a connection.
"""

import io
import unittest
import urllib.error
import urllib.request

import jira_sync


class TokenStaysWithTheSite(unittest.TestCase):
    def test_a_site_that_is_not_https_is_refused(self):
        for site in ("http://example.atlassian.net", "example.atlassian.net", "file:///etc/passwd", ""):
            with self.assertRaises(ValueError, msg=site):
                jira_sync.Jira(site, "me@example.com", "dummy-token")

    def test_an_https_site_is_accepted(self):
        j = jira_sync.Jira("https://example.atlassian.net/", "me@example.com", "dummy-token")
        self.assertEqual(j.site, "https://example.atlassian.net")

    def redirect(self, newurl):
        req = urllib.request.Request("https://example.atlassian.net/rest/api/3/myself")
        req.add_header("Authorization", "Basic ZHVtbXk=")
        return jira_sync.SameOriginRedirects().redirect_request(
            req, io.BytesIO(b""), 302, "Found", {}, newurl)

    def test_a_redirect_to_another_origin_is_refused(self):
        for newurl in (
            "https://evil.example/rest/api/3/myself",
            "http://example.atlassian.net/rest/api/3/myself",
            "https://example.atlassian.net:8443/rest/api/3/myself",
        ):
            with self.assertRaises(urllib.error.HTTPError, msg=newurl):
                self.redirect(newurl)

    def test_a_redirect_within_the_site_is_followed(self):
        new = self.redirect("https://example.atlassian.net/rest/api/3/user")
        self.assertEqual(new.full_url, "https://example.atlassian.net/rest/api/3/user")


if __name__ == "__main__":
    unittest.main()
