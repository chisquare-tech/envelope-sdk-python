import hashlib
import hmac
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from envelope_sdk import Envelope, EnvelopeError, Page, WebhookVerificationError, verify_webhook


class _Handler(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def _send(self, status, doc, headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(json.dumps(doc).encode())

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        _Handler.seen.append((self.path, dict(self.headers), json.loads(body)))
        self._send(202, {"success": True, "data": {"id": "msg_1", "status": "queued"}})

    def do_GET(self):
        if self.path.startswith("/inboxes"):
            self._send(200, {"data": [{"id": "in_1"}], "meta": {"nextCursor": "c2"}})
        else:
            self._send(429, {"success": False, "message": "slow down", "data": {"code": "rate_limited"}}, {"Retry-After": "7"})


class SDKTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.c = Envelope("env_test_x", base_url="http://127.0.0.1:%d" % cls.srv.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_send(self):
        r = self.c.messages.send({"from": "a@b.test", "to": ["c@d.test"], "subject": "Hi", "text": "x"}, idempotency_key="k1")
        self.assertEqual(r["id"], "msg_1")
        path, headers, body = _Handler.seen[-1]
        self.assertEqual(path, "/messages")
        self.assertEqual(headers["Authorization"], "Bearer env_test_x")
        self.assertEqual(headers["Idempotency-Key"], "k1")
        self.assertEqual(body["from"], "a@b.test")

    def test_pages_and_errors(self):
        p = self.c.inboxes.list(cursor="c1", limit=10)
        self.assertIsInstance(p, Page)
        self.assertEqual((p.data[0]["id"], p.next_cursor), ("in_1", "c2"))
        with self.assertRaises(EnvelopeError) as cm:
            self.c.messages.get("m 1")
        e = cm.exception
        self.assertEqual((e.status, e.code, e.message, e.retry_after), (429, "rate_limited", "slow down", 7))

    def test_verify_webhook(self):
        body = json.dumps({"id": "ev_1", "type": "message.delivered"}).encode()
        t = str(int(time.time()))
        sig = lambda s, ts=t: hmac.new(s.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
        self.assertEqual(verify_webhook(body, "t=%s,v1=%s" % (t, sig("whsec_a")), "whsec_a")["type"], "message.delivered")
        self.assertEqual(verify_webhook(body, "t=%s,v1=%s,v1=%s" % (t, sig("whsec_old"), sig("whsec_a")), "whsec_a")["id"], "ev_1")
        old = str(int(t) - 600)
        for h in ["t=%s,v1=%s" % (t, sig("whsec_b")), "t=%s,v1=%s" % (old, sig("whsec_a", old)), "t=" + t, "junk"]:
            with self.assertRaises(WebhookVerificationError):
                verify_webhook(body, h, "whsec_a")
        with self.assertRaises(WebhookVerificationError):
            verify_webhook(body + b" ", "t=%s,v1=%s" % (t, sig("whsec_a")), "whsec_a")


if __name__ == "__main__":
    unittest.main()
