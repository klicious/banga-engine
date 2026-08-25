"""template.yaml structural checks — default-stack behavioural identity + safe wiring.

Parses the SAM template with a CFN-tag-aware YAML loader (no AWS, no sam CLI) and asserts the
mechanical invariants that make a default-stack redeploy from this template — with DEFAULT
parameters — behaviourally identical to today, while the three new sources ship UNWIRED.
"""

import pathlib

import yaml


class _CfnLoader(yaml.SafeLoader):
    """SafeLoader that keeps CloudFormation short-form tags (!Ref/!If/!Not/...) as {tag: value}."""


def _cfn_multi(loader, tag_suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return {tag_suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {tag_suffix: loader.construct_sequence(node, deep=True)}
    return {tag_suffix: loader.construct_mapping(node, deep=True)}


_CfnLoader.add_multi_constructor("!", _cfn_multi)

_TEMPLATE = pathlib.Path(__file__).resolve().parents[1] / "template.yaml"


def _load():
    with open(_TEMPLATE, encoding="utf-8") as fh:
        return yaml.load(fh, Loader=_CfnLoader)


def _ingest(t):
    return t["Resources"]["IngestFunction"]["Properties"]


def test_new_source_params_default_to_unwired():
    params = _load()["Parameters"]
    for p in (
        "TelegramWebhookSecretParamName",
        "GithubWebhookSecretParamName",
        "DoorayTaskHookTokenParamName",
        "DoorayTaskProjectIds",
        "DefaultSource",
    ):
        assert params[p]["Default"] == "", p


def test_telegram_ops_param_wired_by_default_with_named_param():
    # R1: telegram-ops carries a NON-EMPTY default (wired on the default stack), unlike the
    # other three sources; its Wired condition still tests the param non-empty so setting it to ""
    # leaves the route UNWIRED (fail closed 404).
    t = _load()
    assert (
        t["Parameters"]["TelegramOpsWebhookSecretParamName"]["Default"]
        == "/banga-events/telegram-ops-webhook-secret"
    )
    assert t["Conditions"]["TelegramOpsWired"] == {
        "Not": [{"Equals": [{"Ref": "TelegramOpsWebhookSecretParamName"}, ""]}]
    }
    env = _ingest(t)["Environment"]["Variables"]
    assert env["TELEGRAM_OPS_WEBHOOK_SECRET_PARAM"] == {
        "If": ["TelegramOpsWired", {"Ref": "TelegramOpsWebhookSecretParamName"},
               {"Ref": "AWS::NoValue"}]
    }


def test_wired_conditions_test_param_nonempty():
    conds = _load()["Conditions"]
    assert conds["TelegramWired"] == {
        "Not": [{"Equals": [{"Ref": "TelegramWebhookSecretParamName"}, ""]}]
    }
    assert conds["GithubWired"] == {
        "Not": [{"Equals": [{"Ref": "GithubWebhookSecretParamName"}, ""]}]
    }
    assert conds["DoorayWired"] == {
        "Not": [{"Equals": [{"Ref": "DoorayTaskHookTokenParamName"}, ""]}]
    }


def test_default_stack_slack_wiring_unchanged():
    # Behavioural identity: slack param default is untouched AND slack env var is UNCONDITIONAL
    # (not wrapped in an !If), so a default-stack deploy wires slack exactly as today.
    t = _load()
    assert (
        t["Parameters"]["SlackSigningSecretParamName"]["Default"]
        == "/banga-events/slack-signing-secret"
    )
    env = _ingest(t)["Environment"]["Variables"]
    assert env["SLACK_SIGNING_SECRET_PARAM"] == {"Ref": "SlackSigningSecretParamName"}
    assert env["BOT_USER_ID"] == {"Ref": "BotUserId"}


def test_new_source_env_vars_are_novalue_when_unwired():
    env = _ingest(_load())["Environment"]["Variables"]
    assert env["TELEGRAM_WEBHOOK_SECRET_PARAM"] == {
        "If": ["TelegramWired", {"Ref": "TelegramWebhookSecretParamName"}, {"Ref": "AWS::NoValue"}]
    }
    assert env["GITHUB_WEBHOOK_SECRET_PARAM"]["If"][0] == "GithubWired"
    assert env["GITHUB_WEBHOOK_SECRET_PARAM"]["If"][2] == {"Ref": "AWS::NoValue"}
    assert env["DOORAY_TASK_HOOK_TOKEN_PARAM"]["If"][0] == "DoorayWired"
    assert env["DEFAULT_SOURCE"]["If"][0] == "DefaultSourceSet"


def test_per_source_ssm_grant_is_conditional_and_per_arn():
    stmts = _ingest(_load())["Policies"][0]["Statement"]
    # base slack grant is unconditional
    sids = [s.get("Sid") for s in stmts if isinstance(s, dict) and "Sid" in s]
    assert "ReadSigningSecret" in sids and "EnqueueEvents" in sids
    # the three new grants are !If-wrapped, one per source, each AWS::NoValue when unwired
    guarded = {s["If"][0]: s for s in stmts if isinstance(s, dict) and "If" in s}
    assert set(guarded) == {
        "TelegramWired", "TelegramOpsWired", "GithubWired", "LinearWired",
        "DoorayWired", "LaneAttestWired",
    }
    for cond, s in guarded.items():
        grant = s["If"][1]
        assert grant["Action"] == ["ssm:GetParameter"], cond
        assert s["If"][2] == {"Ref": "AWS::NoValue"}, cond


def test_lane_attest_key_param_wired_by_default_and_env_novalue_when_blank():
    # ATTEST v1: non-empty default wires the key name; env var is !If-guarded so blanking the param
    # disables stamping (AWS::NoValue -> env unset -> ingest skips).
    t = _load()
    assert t["Parameters"]["LaneAttestKeyParamName"]["Default"] == "/banga-events/lane-attest-key"
    assert t["Conditions"]["LaneAttestWired"] == {
        "Not": [{"Equals": [{"Ref": "LaneAttestKeyParamName"}, ""]}]
    }
    env = _ingest(t)["Environment"]["Variables"]
    assert env["LANE_ATTEST_KEY_PARAM"] == {
        "If": ["LaneAttestWired", {"Ref": "LaneAttestKeyParamName"}, {"Ref": "AWS::NoValue"}]
    }


def test_lane_attest_key_grant_is_conditional_and_per_arn():
    stmts = _ingest(_load())["Policies"][0]["Statement"]
    guarded = {s["If"][0]: s for s in stmts if isinstance(s, dict) and "If" in s}
    assert "LaneAttestWired" in guarded
    grant = guarded["LaneAttestWired"]["If"][1]
    assert grant["Sid"] == "ReadLaneAttestKey"
    assert grant["Action"] == ["ssm:GetParameter"]
    assert guarded["LaneAttestWired"]["If"][2] == {"Ref": "AWS::NoValue"}


def test_ingest_function_url_is_public_unchanged():
    # AuthType NONE is the design (signature verification IS the auth) — unchanged by P1.
    assert _ingest(_load())["FunctionUrlConfig"]["AuthType"] == "NONE"


def test_name_prefix_default_reproduces_default_stack_names():
    # A default-stack redeploy (default NamePrefix) resolves every physical name exactly as
    # today; a second stack overrides NamePrefix so its named resources never collide.
    t = _load()
    assert t["Parameters"]["NamePrefix"]["Default"] == "banga-events"
    res = t["Resources"]
    assert res["EventsTable"]["Properties"]["TableName"] == {"Ref": "NamePrefix"}
    assert res["EventQueue"]["Properties"]["QueueName"] == {"Sub": "${NamePrefix}-queue"}
    assert res["EventDLQ"]["Properties"]["QueueName"] == {"Sub": "${NamePrefix}-dlq"}
    assert res["IngestFunction"]["Properties"]["FunctionName"] == {"Sub": "${NamePrefix}-ingest"}
    assert res["JournalFunction"]["Properties"]["FunctionName"] == {"Sub": "${NamePrefix}-journal"}
    # DynamoDB journal stays Retain (the audit trail is never destroyed on teardown)
    assert res["EventsTable"]["DeletionPolicy"] == "Retain"


# --------------------------------------------------------------------------- #
# EVENT-QUEUE-FIRST additions (T-EQ 2026-08-07): linear / sheetpoll / denylist #
# --------------------------------------------------------------------------- #
def test_teq_params_default_to_unwired():
    params = _load()["Parameters"]
    for p in ("LinearWebhookSecretParamName", "SlackScopeDenylist",
              "SheetPollSaJsonParamName", "SheetPollSheetId", "SheetPollWatchTabs"):
        assert params[p]["Default"] == "", p


def test_linear_env_and_grant_are_conditional():
    t = _load()
    env = _ingest(t)["Environment"]["Variables"]["LINEAR_WEBHOOK_SECRET_PARAM"]
    assert env["If"][0] == "LinearWired"
    assert env["If"][2] == {"Ref": "AWS::NoValue"}
    sids = []
    for stmt in _ingest(t)["Policies"][0]["Statement"]:
        if "If" in stmt and stmt["If"][0] == "LinearWired":
            sids.append(stmt["If"][1]["Sid"])
            assert stmt["If"][1]["Action"] == ["ssm:GetParameter"]
    assert sids == ["ReadLinearSecret"]


def test_journal_scope_denylist_env_is_conditional():
    t = _load()
    env = t["Resources"]["JournalFunction"]["Properties"]["Environment"]["Variables"]
    deny = env["SLACK_SCOPE_DENYLIST"]
    assert deny["If"][0] == "SlackScopeDenylistSet"
    assert deny["If"][2] == {"Ref": "AWS::NoValue"}


def test_sheetpoll_function_is_fully_conditional_and_least_privilege():
    t = _load()
    fn = t["Resources"]["SheetPollFunction"]
    assert fn["Condition"] == "SheetPollWired"
    props = fn["Properties"]
    assert props["Handler"] == "sheetpoll.lambda_handler"
    assert props["CodeUri"] == "src/ingest/"          # shares the attest-stamping enqueue
    sids = set()
    for stmt in props["Policies"][0]["Statement"]:
        if "Sid" in stmt:
            sids.add(stmt["Sid"])
            if stmt["Sid"] == "SheetPollState":
                assert sorted(stmt["Action"]) == ["dynamodb:GetItem", "dynamodb:PutItem"]
            if stmt["Sid"] == "EnqueueSheetEvents":
                assert stmt["Action"] == ["sqs:SendMessage"]
    assert sids == {"ReadSheetSaJson", "EnqueueSheetEvents", "SheetPollState"}


def test_sheetpoll_wired_condition_requires_both_params():
    conds = _load()["Conditions"]
    both = conds["SheetPollWired"]["And"]
    assert both == [{"Condition": "SheetPollSaSet"}, {"Condition": "SheetPollSheetSet"}]
