import asyncio
import re

import pytest

from app.core.enums import ActionResult, AllowEntryType, ModerationAction
from app.moderation.recorder import ModerationRecorder
from app.services.allowlist_service import AllowlistError, AllowlistService
from app.services.case_service import CaseDraft, CaseService
from app.services.guild_config import GuildConfigService
from app.services.hash_service import HashError, HashService
from app.services.retention import RetentionService
from app.core.models import ImageHashes


def draft(message_id=1, status="SCAM"):
    return CaseDraft(guild_id=1, channel_id=2, message_id=message_id, user_id=3, username="u", category="PHISHING",
                     result_status=status, risk_level="HIGH", risk_score=0.8, confidence=0.9, priority="HIGH",
                     signals=[{"code": "x"}], ai_summary="s", ai_status="OK", content_excerpt="hi", urls=[],
                     attachments=[])


async def test_migrations_idempotent(db):
    assert await db.migrate() == []
    tables = {r[0] for r in await db.fetchall("SELECT name FROM sqlite_master WHERE type='table'")}
    for t in ("guild_config", "scan_results", "security_cases", "case_events", "verified_hashes", "allowlist",
              "moderation_actions", "audit_logs", "security_events"):
        assert t in tables


async def test_case_ids_unique_and_one_case_per_message(db, settings):
    cases = CaseService(db, settings.tz)
    ids = await asyncio.gather(*(cases.create_or_update(draft(i)) for i in range(1, 21)))
    case_ids = [c for c, _ in ids]
    assert len(set(case_ids)) == 20
    assert all(re.match(r"^IME-\d{8}-\d{6}$", c) for c in case_ids)
    again, created = await cases.create_or_update(draft(1, "SUSPICIOUS"))
    assert again == case_ids[0] and created is False
    events = await db.fetchall("SELECT event_type FROM case_events WHERE case_id=?", (again,))
    assert [e[0] for e in events] == ["DETECTED", "RESCAN"]


async def test_claim_prevents_double_action(db, settings):
    cases = CaseService(db, settings.tz)
    case_id, _ = await cases.create_or_update(draft())
    results = await asyncio.gather(cases.claim(case_id, 10), cases.claim(case_id, 11), cases.claim(case_id, 12))
    assert sorted(results) == [False, False, True]
    await cases.release(case_id, 999)  # wrong moderator cannot release
    assert (await cases.get(case_id))["review_status"] == "IN_PROGRESS"


async def test_recorder_resolves_case_transactionally(db, settings, audit):
    cases = CaseService(db, settings.tz)
    case_id, _ = await cases.create_or_update(draft())
    assert await cases.claim(case_id, 10)
    await ModerationRecorder(db, audit).record(
        case_id=case_id, guild_id=1, target_user_id=3, message_id=1, moderator_id=10,
        action=ModerationAction.FALSE_POSITIVE, reason="legit RP", result=ActionResult.SUCCESS,
        resolve_status="FALSE_POSITIVE")
    case = await cases.get(case_id)
    assert case["review_status"] == "FALSE_POSITIVE" and case["result_status"] == "FALSE_POSITIVE"
    assert case["resolved_by"] == 10
    assert not await cases.claim(case_id, 11)
    history = await cases.history(case_id)
    assert any(a["action"] == "FALSE_POSITIVE" for a in history["actions"])
    assert any(a["category"] == "moderation" for a in history["audit"])


async def test_hash_lifecycle(db, audit):
    hashes = HashService(db, audit)
    hid, created = await hashes.add(hash_value="ffff0000ffff0000", algorithm="phash", category="FAKE_NITRO",
                                    verified_by=5)
    assert created and hashes.active_count == 1
    m = hashes.match(ImageHashes(phash="ffff0000ffff0001", dhash="0000000000000000"), threshold=4)
    assert m is not None and m.hash_id == hid and m.distance == 1
    assert hashes.match(ImageHashes(phash="0000ffff0000ffff", dhash="1" * 16), threshold=4) is None
    assert await hashes.remove(hash_ref=str(hid), removed_by=6, reason="fp") == hid
    assert hashes.active_count == 0
    _, created_again = await hashes.add(hash_value="ffff0000ffff0000", algorithm="phash", category="FAKE_NITRO",
                                        verified_by=5)
    assert created_again is False and hashes.active_count == 1
    assert [h["action"] for h in await hashes.history(hid)] == ["ADD", "REMOVE", "REACTIVATE"]
    with pytest.raises(HashError):
        await hashes.add(hash_value="xyz'; DROP TABLE x;--", algorithm="phash", category="OTHER", verified_by=1)


async def test_allowlist(db, audit):
    al = AllowlistService(db, audit)
    await al.allow(1, AllowEntryType.ROLE, "<@&123456789012345678>", 9)
    assert al.is_exempt(1, 5, [123456789012345678], []) == "role_allowlisted"
    await al.allow(1, AllowEntryType.DOMAIN, "https://www.Partner.Example/path", 9)
    assert "partner.example" in al.domains(1)[0]
    res = await al.deny(1, AllowEntryType.DOMAIN, "partner.example", 9)
    assert res == {"removed_allow": True, "added_deny": True}
    assert "partner.example" in al.domains(1)[1]
    with pytest.raises(AllowlistError):
        await al.allow(1, AllowEntryType.USER, "not-an-id", 9)
    sec = await db.fetchval("SELECT COUNT(*) FROM security_events WHERE event_type='allowlist_change'")
    assert sec == 3


async def test_guild_config_update_logs_security_event(db, settings, audit):
    svc = GuildConfigService(db, settings, audit)
    cfg = await svc.update(1, 9, {"ai_enabled": False, "hash_match_threshold": 2, "evil_column": 1})
    assert cfg.ai_enabled is False and cfg.hash_match_threshold == 2
    assert await db.fetchval("SELECT COUNT(*) FROM security_events WHERE event_type='configuration_change'") == 1


async def test_retention_respects_categories(db, audit, tmp_path):
    old = "2020-01-01T00:00:00.000000+00:00"
    for cat in ("performance", "moderation", "security"):
        await db.execute("INSERT INTO audit_logs(category, event, created_at) VALUES (?,?,?)", (cat, "e", old))
    await db.execute("INSERT INTO audit_logs(category, event, created_at) VALUES ('moderation','new',?)",
                     ("2099-01-01T00:00:00.000000+00:00",))
    await RetentionService(db, audit, tmp_path / "logs").run()
    remaining = [r[0] for r in await db.fetchall("SELECT event FROM audit_logs WHERE category != 'system'")]
    assert remaining == ["new"]
