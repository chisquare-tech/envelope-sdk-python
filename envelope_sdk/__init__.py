"""The Envelope API for Python: send and receive mail, inboxes, domains, webhooks."""
from ._generated import *  # noqa: F401,F403
from ._generated import DEFAULT_BASE_URL, Envelope
from ._runtime import SIGNATURE_HEADER, VERSION, EnvelopeError, Page, WebhookVerificationError, verify_webhook

__version__ = VERSION
__all__ = ["Envelope", "EnvelopeError", "Page", "WebhookVerificationError", "verify_webhook", "SIGNATURE_HEADER", "DEFAULT_BASE_URL"]
