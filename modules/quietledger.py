"""IS-QuietLedger — bounded rolling log of gate-evaluated mail (record stage).

Records compact, sanitised metadata + 1-line summary for mail that passed
IS-NoiseFilter and reached the pre-gate/gate stages, tagged by disposition
(``quiet``, ``alerted``, ``scam_flagged``). Lets the agent inspect recent
non-urgent confirmations/receipts on demand via ``inbox_sentinel_recent``
without buzzing the user or injecting email into live sessions.

Safety invariants:
- Strictly read-only mailbox scope (``gmail.readonly``); never sends or mutates mail.
- Never stores raw email bodies, attachments, links, or drafts.
- Heuristically redacts common secret/token prefixes, URL query tokens, and
  numeric/hyphenated/labelled OTP or verification codes from subjects and
  1-line summaries before persisting to profile-scoped ``ctx.state``
  (best-effort defence-in-depth, not exhaustive).
- Bounded ring buffer (default 100 entries, 48h TTL) with ``(account_id, msg_id)``
  deduplication and corrupt-state recovery.
- Hard prefilter drops (IS-NoiseFilter promo/social, learned blocked senders)
  and disabled accounts are not sent to this stage so promotional spam never
  crowds out real confirmations.
"""

import math
import re
import time

NAME = "quietledger"
BRAND = "IS-QuietLedger"
VERSION = "1.0.0"
STAGES = ("record",)
PRIORITY = 10
DEFAULT_ENABLED = True
SCOPES = ("gmail.readonly",)

DEFAULT_MAX_ENTRIES = 100
DEFAULT_TTL_HOURS = 48
VALID_DISPOSITIONS = frozenset({"quiet", "alerted", "scam_flagged"})

_SECRET_RE = re.compile(
    r"(?:-----BEGIN [A-Z0-9 ]+-----"
    r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{8,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{10,}"
    r"|\bglpat-[A-Za-z0-9_-]{10,}"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bsk_(?:live|test)_[A-Za-z0-9]{10,}"
    r"|\bsk-[A-Za-z0-9_-]{10,}"
    r"|\bAIza[0-9A-Za-z_-]{10,}"
    r"|\bxox[baprsce]-[0-9A-Za-z-]{10,}"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|\bBearer\s+[A-Za-z0-9._~+/=-]{12,})",
    re.IGNORECASE,
)

_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&#](?:[a-z0-9_]{0,20}_)?(?:token|auth|key|code|secret|sig|signature)=)[^&\s#]+"
)

# Bounded, non-overlapping separator (strictly O(N)): optional "is/are", then
# either punctuation with optional spaces OR mandatory spaces — never \s*\s+.
_SEP = r"(?:[ \t]+(?i:is|are))?(?:[ \t]{0,4}[:#–—-][ \t]{0,4}|[ \t]{1,4})[\"'`]?"

_OTP_LABELLED_RE = re.compile(
    r"(?i)(\b(?:otp|passcode|apple\s+id\s+code|confirmation(?:\s+code)?"
    r"|verification(?:\s+code)?|security(?:\s+code)?"
    r"|one-time(?:\s+(?:code|password|pin))?|2fa(?:\s+code)?|login\s+code"
    r"|sign-?in\s+code|auth(?:entication)?\s+code|temporary\s+password|pin|code)\b"
    r"(?:[ \t]+(?:is|are))?(?:[ \t]{0,4}[:#–—-][ \t]{0,4}|[ \t]{1,4})[\"'`]?)"
    r"(?:\d{3}[-\s]\d{3}|\d{4,8})\b"
)

_OTP_ALNUM_LABELLED_RE = re.compile(
    r"(\b(?i:otp|passcode|confirmation\s+code|verification\s+code"
    r"|security\s+code|one-time\s+code|2fa\s+code|login\s+code"
    r"|sign-?in\s+code|temporary\s+password)\b" + _SEP + r")"
    r"(?=[A-Z0-9-]*\d)[A-Z0-9]{3,4}-[A-Z0-9]{3,4}\b"
)

_OTP_BEFORE_LABEL_RE = re.compile(
    r"(?i)\b(?:\d{3}[-\s]\d{3}|\d{4,8})\b"
    r"(\s+is\s+(?:your|the)\s+(?:otp|code|pin|passcode|apple\s+id"
    r"|confirmation|verification|security|one-time|2fa|login|sign-?in|temporary\s+password))"
)

_OTP_CONTEXT_RE = re.compile(
    r"(?i)\b(?:otp|one-time|apple\s+id\s+code|confirmation\s+code"
    r"|verification\s+code|security\s+code|passcode|temporary\s+password"
    r"|2fa|two-factor|login\s+code|sign-?in\s+code|verify\s+your\s+login)\b"
)

_OTP_NUMERIC_RE = re.compile(r"\b(?:\d{3}[-\s]\d{3}|\d{4,8})\b")

_SCRUB_MAX_CHARS = 4000


def clamp_int(value, default, lo, hi):
    if isinstance(value, bool):
        return default
    try:
        num = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(lo, min(hi, num))


def scrub_sensitive(text):
    """Heuristically redact common secret prefixes, query tokens, and OTP codes."""
    if not isinstance(text, str) or not text:
        return ""
    cleaned = _SECRET_RE.sub("(redacted)", text[:_SCRUB_MAX_CHARS])
    cleaned = _QUERY_SECRET_RE.sub(r"\1(redacted)", cleaned)
    cleaned = _OTP_LABELLED_RE.sub(r"\1(redacted-code)", cleaned)
    cleaned = _OTP_ALNUM_LABELLED_RE.sub(r"\1(redacted-code)", cleaned)
    cleaned = _OTP_BEFORE_LABEL_RE.sub(r"(redacted-code)\1", cleaned)
    if _OTP_CONTEXT_RE.search(cleaned):
        cleaned = _OTP_NUMERIC_RE.sub("(redacted-code)", cleaned)
    return cleaned


def _valid_ts(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value <= 0:
        return None
    return float(value)


def prune_entries(raw, *, now, ttl_hours=DEFAULT_TTL_HOURS,
                  max_entries=DEFAULT_MAX_ENTRIES):
    """Drop malformed or expired rows and cap to the newest ``max_entries``."""
    if not isinstance(raw, list):
        return []
    ttl_seconds = max(1, ttl_hours) * 3600
    cutoff = now - ttl_seconds
    valid = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        ts = _valid_ts(item.get("ts"))
        if ts is None or ts < cutoff:
            continue
        disp = item.get("disposition")
        if disp not in VALID_DISPOSITIONS:
            continue
        valid.append(item)
    valid.sort(key=lambda e: float(e["ts"]))
    if len(valid) > max_entries:
        valid = valid[-max_entries:]
    return valid


def record(message, api):
    disposition = message.get("disposition")
    if disposition not in VALID_DISPOSITIONS:
        return None

    max_entries = clamp_int(
        api.config_get("quietledger_max_entries", DEFAULT_MAX_ENTRIES),
        DEFAULT_MAX_ENTRIES, 1, 200,
    )
    ttl_hours = clamp_int(
        api.config_get("quietledger_ttl_hours", DEFAULT_TTL_HOURS),
        DEFAULT_TTL_HOURS, 1, 168,
    )
    now = time.time()

    account_id = api.safe_text(message.get("account_id") or "default", 60) or "default"
    mid = str(message.get("mid", "") or "")
    mid_prefix = str(message.get("mid_prefix", "") or "")
    raw_msg_id = f"{mid_prefix}:{mid}" if (mid_prefix and mid) else mid
    msg_id = api.safe_text(raw_msg_id, 120)

    entry = {
        "ts": int(now),
        "account_id": account_id,
        "msg_id": msg_id,
        "from": api.safe_text(message.get("sender", ""), 160),
        "subject": api.safe_text(scrub_sensitive(str(message.get("subject", ""))), 200),
        "disposition": disposition,
        "reason": api.safe_text(
            scrub_sensitive(str(message.get("disposition_reason", ""))), 240
        ),
    }
    account_label = api.safe_text(message.get("account_label") or "", 60)
    if account_label:
        entry["account_label"] = account_label

    entries = prune_entries(
        api.state_get("entries", []),
        now=now,
        ttl_hours=ttl_hours,
        max_entries=max_entries,
    )
    if msg_id:
        entries = [
            e for e in entries
            if not (e.get("account_id") == account_id and e.get("msg_id") == msg_id)
        ]
    entries.append(entry)
    if len(entries) > max_entries:
        entries = entries[-max_entries:]
    api.state_set("entries", entries)
    return {"recorded": True, "disposition": disposition}
