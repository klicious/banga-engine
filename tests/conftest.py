"""Load the two Lambda handler modules under distinct names.

Both functions ship an ``app.py`` (Lambda convention: Handler=app.lambda_handler), so a
plain ``import app`` would collide. We load each by file path under a unique module name
and register it in ``sys.modules`` so the test files can ``import ingest_app`` /
``import journal_app``. No AWS or network is touched at import time (clients are lazy).
"""
import importlib.util
import os
import pathlib
import sys

_ROOT = pathlib.Path(__file__).resolve().parents[1]

# The ingest Lambda deploys from src/ingest/ as flat top-level modules (app, registry,
# handlers, boundaries, slack_adapter, github_adapter, telegram_adapter,
# dooray_task_adapter, _wireclock, envelope) — exactly as the Lambda imports them at
# runtime (CodeUri: src/ingest/). Put it on sys.path BEFORE loading app.py so its internal
# imports resolve and the ported adapter tests can `import github_adapter` directly.
_INGEST_SRC = _ROOT / "src" / "ingest"
if str(_INGEST_SRC) not in sys.path:
    sys.path.insert(0, str(_INGEST_SRC))

# So any offline boto3 client construction (all lazy) never raises NoRegionError.
os.environ.setdefault("AWS_DEFAULT_REGION", "ap-northeast-2")


def _load(mod_name, rel_path):
    path = _ROOT / rel_path
    spec = importlib.util.spec_from_file_location(mod_name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


ingest_app = _load("ingest_app", "src/ingest/app.py")
journal_app = _load("journal_app", "src/journal/app.py")
coalesce = _load("coalesce", "local/coalesce.py")
store = _load("store", "local/store.py")
# drain imports the flat sibling modules ``store`` / ``coalesce`` — load it AFTER them so those
# names already resolve from sys.modules (mirrors the Lambda-flat runtime import path).
drain = _load("drain", "local/drain.py")
# M2 typed-inbox screener layer. Order matters and mirrors the runtime import path: ``routing`` is
# pure, ``exemplars`` imports ``store``, ``screener`` imports ``store``/``routing``/``exemplars``
# — all already in sys.modules by the time each is loaded.
routing = _load("routing", "local/routing.py")
exemplars = _load("exemplars", "local/exemplars.py")
screener = _load("screener", "local/screener.py")
# M4 producer emitter. Imports only the flat ``store`` sibling (already in sys.modules above),
# so it loads last with no ordering constraint of its own.
emit = _load("emit", "local/emit.py")
