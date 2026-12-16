"""IS-QuietLedger and inbox_sentinel_recent tests.

Fictional mail only; no network, no real model calls.
"""
from __future__ import annotations

import asyncio
import json
import logging

import pytest

from conftest import ParsedBox, TextBox

pytestmark = pytest.mark.usefixtures("capture_notifications")


async def _run(plugin, ctx, *, mid="m1", sender="courier@parcels.test",
               subject="Parcel delivered", body="Left at front porch.",
               label_ids=None, account=None, links=None, attachments=None):
    content = {
        "body": body,
        "attachments": attachments or [],
        "links": links or [],
    }
    await plugin._run_pipeline(
        ctx,
        mid_prefix="gmail",
        mid=mid,
        sender=sender,
        subject=subject,
        recipient="me@example.test",
        reply_to=sender,
        label_ids=list(label_ids or []),
        fetch_body=lambda: content,
        account=account,
    )


def _recent(plugin, ctx, args=None):
    return plugin._recent(ctx, args or {})


# ---------------------------------------------------------------- dispositions

def test_quiet_gate_confirmation_recorded_without_buzzing(plugin, ctx):
    ctx.llm.structured_result = ParsedBox({
        "verdict": "NOISE",
        "summary": "Parcel delivery confirmation for Order #44219.",
    })
    asyncio.run(_run(
        plugin, ctx,
        mid="m-parcel",
        sender="Dispatch <noreply@parcels.test>",
        subject="Order #44219 delivered",
        body="RAW_BODY_SECRET_SENTINEL_DO_NOT_STORE",
    ))
    assert ctx.delivered_messages == []
    res = _recent(plugin, ctx, {"disposition": "quiet"})
    assert res["ok"] is True
    assert res["enabled"] is True
    assert res["count"] == 1
    entry = res["entries"][0]
    assert entry["msg_id"] == "gmail:m-parcel"
    assert entry["account_id"] == "default"
    assert entry["disposition"] == "quiet"
    assert "44219" in entry["subject"]
    assert "delivered" in entry["subject"]
    assert "44219" in entry["reason"]
    assert "body" not in entry
    assert "RAW_BODY_SECRET_SENTINEL_DO_NOT_STORE" not in json.dumps(res)
    assert not ctx.injected_messages


def test_alerted_and_scam_flagged_dispositions_recorded(plugin, ctx):
    # 1. Delivered IMPORTANT alert
    ctx.llm.structured_result = ParsedBox({
        "verdict": "IMPORTANT",
        "summary": "Dentist appointment rescheduled to Thursday.",
    })
    ctx.llm.complete_result = TextBox("Thanks, Thursday works.")
    asyncio.run(_run(
        plugin, ctx, mid="m-alert", sender="clinic@dental.test",
        subject="Appointment change", body="Please confirm Thursday at 10:00.",
    ))
    assert len(ctx.delivered_messages) == 1

    # 2. Scam-flagged message (deterministic link/attachment or scam signal)
    ctx.llm.structured_result = ParsedBox({
        "verdict": "NOISE",
        "summary": "Claims urgent account suspension.",
    })
    asyncio.run(_run(
        plugin, ctx, mid="m-scam", sender="alerts@suspicious.test",
        subject="Urgent: verify account immediately",
        body="Click to verify your bank password now.",
        links=["http://198.51.100.10/login"],
    ))
    assert len(ctx.delivered_messages) == 2

    all_res = _recent(plugin, ctx, {"disposition": "all"})
    assert {e["disposition"] for e in all_res["entries"]} == {"alerted", "scam_flagged"}

    alerted = _recent(plugin, ctx, {"disposition": "alerted"})
    assert [e["msg_id"] for e in alerted["entries"]] == ["gmail:m-alert"]

    scams = _recent(plugin, ctx, {"disposition": "scam_flagged"})
    assert [e["msg_id"] for e in scams["entries"]] == ["gmail:m-scam"]
    assert "IS-LinkGuard" in scams["entries"][0]["reason"]


def test_noisefilter_hard_drops_stay_out_of_ledger(plugin, ctx):
    asyncio.run(_run(
        plugin, ctx, mid="m-promo", sender="deals@shop.test",
        subject="50% off summer sale", body="Buy now!",
        label_ids=["CATEGORY_PROMOTIONS"],
    ))
    assert ctx.delivered_messages == []
    res = _recent(plugin, ctx)
    assert res["count"] == 0
    assert res["total_retained"] == 0


def test_unparseable_gate_output_recorded_as_quiet(plugin, ctx):
    ctx.llm.structured_result = ParsedBox({"verdict": "MAYBE", "summary": ""})
    asyncio.run(_run(plugin, ctx, mid="m-badgate", subject="Letter confirmation"))
    assert ctx.delivered_messages == []
    res = _recent(plugin, ctx, {"disposition": "quiet"})
    assert res["count"] == 1
    assert res["entries"][0]["msg_id"] == "gmail:m-badgate"
    assert "unparseable" in res["entries"][0]["reason"]


def test_stormshield_suppression_recorded_as_quiet(plugin, ctx):
    ctx.config["storm_threshold"] = 2
    ctx.llm.structured_result = ParsedBox({
        "verdict": "IMPORTANT",
        "summary": "Build notice.",
    })
    ctx.llm.complete_result = TextBox("NO REPLY NEEDED")
    asyncio.run(_run(plugin, ctx, mid="m-s1", subject="Build ping", body="Same body"))
    asyncio.run(_run(plugin, ctx, mid="m-s2", subject="Build ping", body="Same body"))
    assert len(ctx.delivered_messages) == 1  # second suppressed by StormShield
    by_id = {e["msg_id"]: e for e in _recent(plugin, ctx)["entries"]}
    assert by_id["gmail:m-s1"]["disposition"] == "alerted"
    assert by_id["gmail:m-s2"]["disposition"] == "quiet"
    assert "storm" in by_id["gmail:m-s2"]["reason"]


# ---------------------------------------------------------------- redaction & privacy

def test_otp_codes_and_secret_tokens_are_redacted(plugin, ctx):
    ctx.llm.structured_result = ParsedBox({
        "verdict": "NOISE",
        "summary": (
            "Your verification code is 482910 and token "
            "ghp_abcdefghijklmnopqrstuvwxyz1234 with Bearer secretTokenValue99999"
        ),
    })
    asyncio.run(_run(
        plugin, ctx, mid="m-otp", sender="auth@service.test",
        subject="739201 is your one-time passcode (sk-liveSecretKey123456)",
        body="Never store this raw body 999888.",
    ))
    entry = _recent(plugin, ctx)["entries"][0]
    for leaked in ("482910", "739201", "ghp_abcdefgh", "sk-liveSecret",
                   "secretTokenValue", "999888"):
        assert leaked not in entry["subject"]
        assert leaked not in entry["reason"]
    assert "(redacted-code)" in entry["subject"]
    assert "(redacted-code)" in entry["reason"]
    assert "(redacted)" in entry["reason"]


def test_quietledger_does_not_leak_identifiers_into_logs(plugin, ctx, caplog):
    caplog.set_level(logging.INFO)
    ctx.llm.structured_result = ParsedBox({
        "verdict": "NOISE",
        "summary": "Receipt from FictionalMerchant.",
    })
    asyncio.run(_run(
        plugin, ctx, mid="m-priv",
        sender="billing@private-merchant.test",
        subject="Receipt-Unique-Fixture-99",
    ))
    assert "private-merchant.test" not in caplog.text
    assert "Receipt-Unique-Fixture-99" not in caplog.text
    assert "FictionalMerchant" not in caplog.text


# ---------------------------------------------------------------- bounds, TTL, dedupe, recovery

def test_ring_buffer_cap_ttl_and_deduplication(plugin, ctx, monkeypatch):
    mod = plugin._modules()["quietledger"]
    ctx.config["quietledger_max_entries"] = 3
    ctx.config["quietledger_ttl_hours"] = 24
    ctx.llm.structured_result = ParsedBox({"verdict": "NOISE", "summary": "Receipt."})

    clock = [1_700_000_000.0]
    monkeypatch.setattr(mod.time, "time", lambda: clock[0])
    monkeypatch.setattr(plugin.time, "time", lambda: clock[0])

    # Write 4 distinct entries -> capped at newest 3
    for i in range(4):
        clock[0] += 60
        asyncio.run(_run(plugin, ctx, mid=f"m{i}", subject=f"Receipt {i}"))
    res = _recent(plugin, ctx)
    assert [e["msg_id"] for e in res["entries"]] == ["gmail:m3", "gmail:m2", "gmail:m1"]

    # Retry of same msg_id deduplicates instead of adding a 4th copy
    clock[0] += 60
    asyncio.run(_run(plugin, ctx, mid="m2", subject="Receipt 2 updated"))
    res = _recent(plugin, ctx)
    assert [e["msg_id"] for e in res["entries"]] == ["gmail:m2", "gmail:m3", "gmail:m1"]
    assert res["entries"][0]["subject"] == "Receipt 2 updated"

    # Advance past 24h TTL -> expired entries drop on read without crashing
    clock[0] += 25 * 3600
    assert _recent(plugin, ctx)["entries"] == []
    assert plugin._status(ctx)["quietledger_entries"] == 0


def test_corrupt_state_recovers_cleanly(plugin, ctx):
    ctx.state.set("module_quietledger_entries", "not-a-list")
    assert _recent(plugin, ctx)["entries"] == []

    ctx.state.set("module_quietledger_entries", [
        "bad-row",
        {"ts": True, "disposition": "quiet"},
        {"ts": float("nan"), "disposition": "quiet"},
        {"ts": 1_900_000_000, "disposition": "bogus"},
    ])
    assert _recent(plugin, ctx)["entries"] == []

    ctx.llm.structured_result = ParsedBox({"verdict": "NOISE", "summary": "Ok."})
    asyncio.run(_run(plugin, ctx, mid="m-clean", subject="Clean confirmation"))
    res = _recent(plugin, ctx)
    assert [e["msg_id"] for e in res["entries"]] == ["gmail:m-clean"]


# ---------------------------------------------------------------- filtering, toggles, multi-account

def test_recent_filters_limit_since_hours_and_account_id(plugin, ctx, monkeypatch):
    mod = plugin._modules()["quietledger"]
    clock = [1_700_000_000.0]
    monkeypatch.setattr(mod.time, "time", lambda: clock[0])
    monkeypatch.setattr(plugin.time, "time", lambda: clock[0])
    ctx.llm.structured_result = ParsedBox({"verdict": "NOISE", "summary": "Receipt."})

    acct_a = {"id": "personal", "label": "Personal", "enabled": True}
    acct_b = {"id": "work", "label": "Work", "enabled": True}

    asyncio.run(_run(plugin, ctx, mid="a1", subject="Old personal", account=acct_a))
    clock[0] += 10 * 3600
    asyncio.run(_run(plugin, ctx, mid="b1", subject="Recent work", account=acct_b))
    clock[0] += 30 * 60
    asyncio.run(_run(plugin, ctx, mid="a2", subject="Recent personal", account=acct_a))

    # since_hours=2 excludes the 10h-old entry
    recent_2h = _recent(plugin, ctx, {"since_hours": 2})
    assert [e["msg_id"] for e in recent_2h["entries"]] == ["gmail:a2", "gmail:b1"]

    # account_id filter scopes cleanly and preserves account_label
    work_only = _recent(plugin, ctx, {"account_id": "work"})
    assert [e["msg_id"] for e in work_only["entries"]] == ["gmail:b1"]
    assert work_only["entries"][0]["account_label"] == "Work"

    # limit caps returned count while total_retained reflects full ledger
    capped = _recent(plugin, ctx, {"limit": 1})
    assert capped["count"] == 1
    assert capped["total_retained"] == 3
    assert capped["entries"][0]["msg_id"] == "gmail:a2"

    # Invalid arguments fail cleanly without raising
    assert _recent(plugin, ctx, {"disposition": "bogus"})["ok"] is False
    assert _recent(plugin, ctx, {"since_hours": -1})["ok"] is False
    assert _recent(plugin, ctx, {"since_hours": True})["ok"] is False
    assert _recent(plugin, ctx, {"since_hours": float("inf")})["ok"] is False


def test_toggle_off_and_module_failure_degrade_safely(plugin, ctx, monkeypatch):
    ctx.config["module_quietledger_enabled"] = False
    ctx.llm.structured_result = ParsedBox({"verdict": "NOISE", "summary": "Quiet."})
    asyncio.run(_run(plugin, ctx, mid="m-off", subject="Skipped"))
    res = _recent(plugin, ctx)
    assert res["enabled"] is False
    assert res["count"] == 0

    # A failing quietledger module must never break alert delivery
    ctx.config["module_quietledger_enabled"] = True
    def boom(message, api):
        raise RuntimeError("disk full")
    monkeypatch.setattr(plugin._modules()["quietledger"], "record", boom)
    ctx.llm.structured_result = ParsedBox({"verdict": "IMPORTANT", "summary": "Urgent."})
    ctx.llm.complete_result = TextBox("Reply draft.")
    asyncio.run(_run(plugin, ctx, mid="m-boom", subject="Urgent notice"))
    assert len(ctx.delivered_messages) == 1
