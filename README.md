# envelope-sdk (Python)

The Envelope API for Python 3.9+: send and receive mail, inboxes, domains, webhooks. Standard library only.

```sh
pip install envelope-sdk
```

```python
from envelope_sdk import Envelope, verify_webhook

envelope = Envelope(os.environ["ENVELOPE_API_KEY"])
sent = envelope.messages.send(
    {"from": "hello@yourdomain.com", "to": ["ada@example.com"], "subject": "Hello", "text": "Sent with Envelope."},
    idempotency_key=order_id,
)

# In your webhook handler, with the raw body:
event = verify_webhook(request.body, request.headers["Envelope-Signature"], secret)
```

Example: `python3 examples/send.py`. Tests: `python3 -m unittest discover -s tests -t .`.

## Webhooks

Every delivery is signed in the `Envelope-Signature` header: `t=<unix>,v1=<hex HMAC-SHA256 of "<t>.<raw body>">`. While a secret is being rotated there is one `v1` per secret. Verify against the raw body, before parsing it; deliveries more than 5 minutes old are refused as replays. Deliveries are at least once: use the event `id` to drop repeats.

## Errors and lists

A failed request raises an error carrying the HTTP status, the API's stable `code` (`not_found`, `rate_limited`…), the message, and `Retry-After` on 429 and 503. Lists that page return the items with a next cursor; pass it back as `cursor` for the next page.

## Generated

The operations and types are generated from the API's OpenAPI document and event catalog (`openapi/v1.json`, `openapi/events.json` in envelope-gox-apps, `cmd/gensdk`). Do not edit generated files; regenerate them.

Reference: https://onenvelope.com/docs/api
