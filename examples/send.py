"""Sends one message and prints its id. With a test key (env_test_…) it is captured, not delivered.

    ENVELOPE_API_KEY=env_test_… ENVELOPE_FROM=hello@yourdomain.com ENVELOPE_TO=you@example.com python3 examples/send.py
"""
import os

from envelope_sdk import DEFAULT_BASE_URL, Envelope

envelope = Envelope(os.environ["ENVELOPE_API_KEY"], base_url=os.environ.get("ENVELOPE_BASE_URL") or DEFAULT_BASE_URL)
sent = envelope.messages.send(
    {"from": os.environ["ENVELOPE_FROM"], "to": [os.environ["ENVELOPE_TO"]], "subject": "Hello from the Python SDK", "text": "Sent with envelope-sdk."},
    idempotency_key=os.environ.get("ENVELOPE_IDEMPOTENCY_KEY") or None,
)
print(sent["id"])
