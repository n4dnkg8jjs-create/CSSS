import os
import tempfile
import unittest
from unittest import mock

import app as server


class ViewerAndSyncTests(unittest.TestCase):
    def setUp(self):
        self.client = server.app.test_client()
        with self.client.session_transaction() as session:
            session["authed"] = True
        server._viewer_dns_cache.clear()

    def test_public_website_gets_short_lived_proxy_url(self):
        with mock.patch.dict(os.environ, {"WEBSITE_VIEWER_ALLOWLIST_ONLY": "0"}):
            with mock.patch.object(server, "_resolve_viewer_host", return_value=["93.184.216.34"]):
                response = self.client.post(
                    "/api/viewer/validate",
                    json={"url": "https://example.com/docs", "doh": True},
                )
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["url"], "https://example.com/docs")
        self.assertIn("/api/viewer/proxy/", payload["proxy_url"])
        self.assertIn("/1/https/example.com/docs", payload["proxy_url"])

    def test_allowlist_mode_is_opt_in_and_enforced_when_enabled(self):
        with mock.patch.dict(os.environ, {"WEBSITE_VIEWER_ALLOWLIST_ONLY": "1"}):
            with mock.patch.object(server.cs, "_allowlist", return_value=["approved.example"]):
                with mock.patch.object(server, "_resolve_viewer_host", return_value=["93.184.216.34"]):
                    response = self.client.post(
                        "/api/viewer/validate",
                        json={"url": "https://outside.example", "doh": False},
                    )
        self.assertEqual(response.status_code, 403)

    def test_private_literal_addresses_are_rejected(self):
        with self.assertRaises(server.ViewerProxyError) as caught:
            server._resolve_viewer_host("127.0.0.1", doh=True)
        self.assertEqual(caught.exception.status, 403)

    def test_doh_queries_a_and_aaaa_over_https(self):
        class FakeResponse:
            def __init__(self, answer):
                self.answer = answer
            def raise_for_status(self):
                pass
            def json(self):
                return {"Status": 0, "Answer": self.answer}

        server._viewer_dns_cache.clear()
        with mock.patch.object(server.requests, "get", side_effect=[
            FakeResponse([{"data": "93.184.216.34", "TTL": 60}]),
            FakeResponse([]),
        ]) as get:
            addresses = server._resolve_viewer_host("example.test", doh=True)
        self.assertEqual(addresses, ["93.184.216.34"])
        self.assertTrue(all(call.args[0].startswith("https://") for call in get.call_args_list))
        self.assertEqual(
            [call.kwargs["params"]["type"] for call in get.call_args_list],
            ["A", "AAAA"],
        )

    def test_html_rewriter_routes_links_through_proxy(self):
        parser = server._ViewerHTMLRewriter(
            "https://example.com/docs/index.html", "signed-token", True
        )
        parser.feed('<html><head></head><body><a href="../start">Open</a></body></html>')
        result = parser.get_html()
        self.assertIn("/api/viewer/proxy/signed-token/1/https/example.com/docs/start", result)
        self.assertIn("window.fetch", result)

    def test_sync_form_values_reach_the_worker_configuration(self):
        server._job["running"] = False
        with mock.patch.object(server.threading, "Thread") as thread:
            response = self.client.post(
                "/api/sync",
                json={
                    "urls": "https://example.com",
                    "retries": "4",
                    "backoff": "2.5",
                    "delay_min": "0.25",
                    "delay_max": "1.5",
                    "timeout": "37",
                },
            )
        self.assertEqual(response.status_code, 200)
        cfg = thread.call_args.kwargs["args"][1]
        self.assertEqual(cfg["retries"], 4)
        self.assertEqual(cfg["backoff"], 2.5)
        self.assertEqual(cfg["delay_min"], 0.25)
        self.assertEqual(cfg["delay_max"], 1.5)
        self.assertEqual(cfg["timeout"], 37)

    def test_timeout_is_used_for_robots_and_page_requests(self):
        config = {
            "user_agent": "test-agent",
            "retries": 1,
            "backoff": 0.1,
            "insecure": False,
            "rotate_user_agent": False,
            "delay_min": 0,
            "delay_max": 0,
            "ignore_robots": False,
            "timeout": 17,
            "passphrase": None,
            "no_url_log": True,
        }
        server._job["stop"] = False
        with tempfile.TemporaryDirectory() as folder:
            log_file = os.path.join(folder, "sync.log")
            with mock.patch.object(server.cs, "LOG_FILE", log_file), \
                 mock.patch.object(server.cs, "build_session", return_value=object()), \
                 mock.patch.object(server.cs, "is_url_fetchable", return_value=(True, "")), \
                 mock.patch.object(server.cs, "robots_allows", return_value=True) as robots, \
                 mock.patch.object(server.cs, "fetch_page", return_value=(200, 12)) as fetch:
                server.run_sync(["https://example.com"], config)
        self.assertEqual(robots.call_args.args[3], 17)
        self.assertEqual(fetch.call_args.args[2], 17)


if __name__ == "__main__":
    unittest.main()
