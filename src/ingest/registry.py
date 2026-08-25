"""Source-adapter registry: maps a source key to its ingest handler.

banga routes each inbound webhook to exactly one adapter by source. The source is the
first segment of the ``/webhook/{source}`` request path; a request that carries no such
segment falls back to ``DEFAULT_SOURCE`` (env, default ``slack``) so a pre-existing
Function-URL integration (which posts to the URL root) keeps routing to the
Slack adapter unchanged.

Adding a source is one line here plus a pure adapter module + its handler — the queue
itself learns nothing source-specific.
"""

import os

import handlers

# source key -> handler. "dooray-tasks" is an alias for the predecessor service's hook path
# so a webhook re-pointed during cutover works whether it targets /webhook/dooray or
# /webhook/dooray-tasks. "telegram-ops" is a SEPARATE source for a second Telegram bot
# (operator ruling R1, 2026-08-01): same telegram verify+normalize logic, its own secret
# param, and a distinct "telegram-ops" source on the envelope so its lane rows never mingle
# with the primary telegram source.
ROUTES = {
    "slack": handlers.handle_slack,
    "github": handlers.handle_github,
    "linear": handlers.handle_linear,
    "telegram": handlers.handle_telegram,
    "telegram-ops": handlers.handle_telegram_ops,
    "dooray": handlers.handle_dooray,
    "dooray-tasks": handlers.handle_dooray,
}

_WEBHOOK_PREFIX = "/webhook/"


def _default_source():
    return os.environ.get("DEFAULT_SOURCE", "slack")


def resolve_source(raw_path):
    """Return the source key from a ``/webhook/{source}`` path, else ``DEFAULT_SOURCE``.

    Only the first path segment after ``/webhook/`` is used (single-segment route);
    deeper segments and the query string are ignored here.
    """
    path = raw_path or ""
    if path.startswith(_WEBHOOK_PREFIX):
        segment = path[len(_WEBHOOK_PREFIX):].strip("/").split("/")[0]
        return segment or _default_source()
    return _default_source()


def get_handler(source):
    """Return the handler for a source key, or None if the source is not registered."""
    return ROUTES.get(source)
