# IME Anti-Scam

Hybrid Discord security moderation bot for the **IME Roleplay** (FiveM) community.

* Local scanners (text, URL, spam, perceptual image hashes) + **Google Gemini** (text + vision).
* **Hybrid moderation**: only moderator-verified image hashes may be auto-deleted. Every AI finding goes
  to human moderators; the AI can never delete, timeout or ban.
* One **security case** per message (`IME-YYYYMMDD-NNNNNN`) linking detection, AI, hash, moderation and
  security events.
* Eight separate log categories (rotating files + SQLite audit trail), retention cleanup, Docker hardening.

---

## 1. Moderation policy (enforced in code)

| Rule | Where |
|---|---|
| Verified scam hash → may auto-delete (`AUTO_DELETE_VERIFIED_HASH=true`, `MODERATION_MODE=hybrid`) | `services/risk_engine.py`, `services/scan_pipeline.py` |
| New images/suspicious text → Gemini → **report to moderators only** | `services/scan_pipeline.py`, `moderation/alerts.py` |
| AI never acts; `AI_AUTO_MODERATION=true` makes the bot **refuse to start** | `config.py` |
| AI error / timeout / 429 / quota / invalid JSON → **UNKNOWN**, never SAFE | `ai/gemini_client.py`, `services/risk_engine.py` |
| Confidence 0.65 / 0.85 = review **priority** only | `services/risk_engine.py` |
| Hashes enter the auto-delete list only via a moderator (`/antiscam hash add`) | `services/hash_service.py` |
| Manual `/antiscam scan` never auto-deletes; `MODERATION_MODE=monitor` never auto-deletes | pipeline + config |
| Finance words (money, crypto, wallet, transfer, donation, payment, QRIS…) are never a signal by themselves; FiveM/RP context (IC money, Tebex, in-game bank…) dampens text signals | `scanners/text_scanner.py`, `ai/prompts.py` |

Result statuses: `SAFE`, `SUSPICIOUS`, `SCAM`, `UNKNOWN`, `PENDING_REVIEW`, `FALSE_POSITIVE`.

## 2. Scan flow

```
message → guild/bot/allowlist checks → dedupe (message_id + content revision, in memory + UNIQUE in SQLite)
        → queue (bounded) → worker (concurrency limit, per-scan timeout)
        → URL extraction & static analysis (never fetched) → text patterns (EN + ID)
        → images: type/size/pixel validation (in memory) → pHash/dHash → verified-hash match
              └─ match → SCAM case → auto-delete (if enabled) → AUTO_DELETE_HASH logged
        → spam window (same content across channels / accounts)
        → Gemini (only if images or local signals; rate-limited, cached, retried) → Pydantic validation
        → risk engine → case (one per message) → moderator report with buttons → SQLite + logs
```

Text-only messages without any local signal or unknown link are **not** sent to Gemini (cost and privacy).
Every valid image that does not match a verified hash **is** analyzed by Gemini.

## 3. Detection coverage

Crypto scams, fake investment, phishing, fake Nitro/Steam gifts, fake giveaways, staff/support impersonation,
malicious URLs (look-alike domains with character folding, punycode, IP hosts, shorteners, high-abuse TLDs,
`user@host` tricks, moderator deny list), credential harvesting (OTP, seed phrase, token, QR login), fake
donation, fake/replacement QRIS, repeated spam (cross-channel and multi-account), known scam images,
and prompt-injection attempts.

## 4. Requirements

* Docker Engine with Compose v2 (`docker compose version`).
* A Discord application/bot and a Google Gemini Developer API key.

### Discord bot setup

1. Developer Portal → *Bot* → enable **MESSAGE CONTENT INTENT** (needed by the scanner). The Server Members
   intent is **not** needed.
2. Invite with scopes `bot applications.commands` and **only** these permissions:
   View Channels, Read Message History, Send Messages, Embed Links, Manage Messages, Moderate Members,
   Ban Members, and (optional, for the moderator-role-change security log) View Audit Log.
   **Do not grant Administrator**; the bot logs a CRITICAL security event if it has it.
3. Put the bot's role **above** the roles of members it may need to timeout/ban (Discord hierarchy).
4. Give the alert channel to moderators only.

Gateway intents used: `guilds`, `guild_messages`, `message_content`, `moderation` (audit-log events).

### Gemini model (do not guess the ID)

The model ID is read only from `GEMINI_MODEL`. Check what your key can use, then verify vision + JSON:

```bash
docker compose run --rm ime-anti-scam python scripts/check_models.py            # list "flash" models
docker compose run --rm ime-anti-scam python scripts/check_models.py --filter ''  # list all
docker compose run --rm ime-anti-scam python scripts/check_models.py --probe --model <model-id>
```

`--probe` sends a small generated image with a JSON schema. `vision: OK` means the model reads images.
If the probe reports a schema error, set `GEMINI_STRUCTURED_OUTPUT=false`; the client also falls back to
plain JSON mode automatically once if the API rejects the schema.

## 5. Deploy

```bash
git clone <your-remote>/ime-anti-scam.git && cd ime-anti-scam
./scripts/init-dirs.sh            # creates data/ logs/ (owner 10001:10001) and .env from the example
nano .env                         # fill DISCORD_TOKEN, MODERATOR_ROLE_IDS, ALERT_CHANNEL_ID, GEMINI_API_KEY, GEMINI_MODEL
docker compose up -d --build
docker compose logs -f ime-anti-scam
docker compose ps                 # STATUS should become "healthy" after ~1-2 minutes
```

Isolation from other services on the server:

* Own Compose project (`name: ime-anti-scam`), own container name and own bridge network
  `ime-anti-scam-net`. **No ports are published** (Discord uses an outbound Gateway connection).
* Only touches `./data` and `./logs` in this folder.
* Hardening: non-root UID 10001, `read_only: true`, `tmpfs /tmp` (noexec), `cap_drop: ALL`,
  `no-new-privileges`, 512 MB memory, 1 CPU, 128 PIDs, `restart: unless-stopped`, Docker log rotation.
* Healthcheck: the bot writes a heartbeat into the tmpfs only while connected to Discord and the database
  answers; `python -m app.healthcheck` fails if it is older than 150 s.

Update: `git pull && docker compose up -d --build`. Stop: `docker compose down` (data and logs are kept).

Backup (safe while running):
```bash
docker compose exec ime-anti-scam python scripts/backup_db.py   # data/backups/, keeps newest 14
```

## 6. Configuration

All variables are validated at startup. Missing or invalid values stop the bot with a message that names
the variable but never prints its value. See `.env.example` for the full list; important extras:

| Variable | Default | Meaning |
|---|---|---|
| `ADMIN_ROLE_IDS` | empty | Roles allowed to run admin commands (owner and moderators with *Manage Server* are admins too) |
| `GEMINI_MAX_CONCURRENCY` / `GEMINI_REQUESTS_PER_MINUTE` | 2 / 10 | Concurrency and token-bucket rate limit |
| `GEMINI_MAX_INPUT_CHARS` / `GEMINI_MAX_IMAGES` / `GEMINI_IMAGE_MAX_SIDE` | 4000 / 3 / 1024 | Input limits (images are downscaled and re-encoded as JPEG without EXIF) |
| `GEMINI_COOLDOWN_SECONDS` | 300 | Circuit-breaker pause after quota exhaustion / auth / unknown model |
| `SCAN_WORKERS` / `SCAN_QUEUE_MAX` / `SCAN_TIMEOUT_SECONDS` | 3 / 500 / 90 | Pipeline limits |
| `HASH_MATCH_THRESHOLD` | 4 | Max pHash Hamming distance (dHash uses half) |
| `TIMEOUT_DEFAULT_MINUTES` / `BAN_DELETE_MESSAGE_SECONDS` | 60 / 86400 | Moderator action defaults |

Runtime overrides per guild (stored in SQLite, every change written to the security log):
`/antiscam config alert_channel scan_enabled ai_enabled auto_delete_verified_hash scan_edited_messages hash_match_threshold`.

## 7. Slash commands

All responses are ephemeral. The group is hidden from members without *Manage Messages*, and every command
re-checks roles in code; denied attempts are written to the security log.

| Command | Access | Purpose |
|---|---|---|
| `/antiscam status` | mod | Discord latency, DB, Gemini circuit/stats, queue, mode |
| `/antiscam scan <link\|id>` | mod | Manual scan (never auto-deletes) |
| `/antiscam review` | mod | Pending cases by priority with links to reports |
| `/antiscam stats [days]` | mod | Scan, case, category and action counts |
| `/antiscam case <case_id>` | mod | Full case + history (security events shown to admins only) |
| `/antiscam config [...]` | admin | View/change runtime config and allow/deny lists |
| `/antiscam allow <type> <value>` | admin | Allowlist user/role/channel/domain |
| `/antiscam deny <type> <value>` | admin | Revoke an allow entry; domains are also deny-listed (strong signal) |
| `/antiscam hash add [case_id\|hash_value]` | mod | Verify scam image hash(es), which enables auto-delete for them |
| `/antiscam hash remove <id\|hash>` | mod | Deactivate (history kept) |
| `/antiscam hash list` | mod | Active (or all) hashes |
| `/antiscam audit view` | admin | Latest audit entries ¹ |
| `/antiscam audit search` | admin | Filter by category, user, actor, case, event, days |
| `/antiscam audit export` | admin | CSV export (formula-injection safe; export is itself audited) |
| `/antiscam logs recent\|user\|message\|moderator\|errors\|stats` | mod | Investigation views |

¹ Discord does not allow a subcommand group (`audit`) to also be a command, so `/antiscam audit` is `/antiscam audit view`.

## 8. Review buttons

**Delete Message · Timeout Member · Ban Member · False Positive · Dismiss Report**

Every button: checks moderator role → Discord permission (moderator *and* bot) → role hierarchy (owner,
moderators, admins and higher roles are protected) → case is still `PENDING` → opens a **confirmation modal**
(reason required for delete/timeout/ban; ban also needs `BAN` typed; timeout asks for a duration) → re-checks
everything → **atomically claims** the case (`PENDING → IN_PROGRESS`; double-clicks and concurrent moderators
are rejected; stale locks expire after 5 min) → performs the action → records moderator ID, reason, result
and Discord error in one transaction → closes the case and **disables all buttons** on the report.
Timeout also deletes the reported message. False Positive on a hash-matched case can deactivate the hash.
Buttons are persistent (`DynamicItem`), so they keep working after restarts.

## 9. Logging, audit and retention

| Category | File | Persisted to SQLite `audit_logs` | Retention |
|---|---|---|---|
| system | `logs/system.log` | INFO+ | 30 days |
| detection | `logs/detection.log` | detections that need review | 90 days |
| ai | `logs/ai.log` | every request (provider, model, input type, timestamps, latency, verdict, tokens, status, retries, error code) | 30 days |
| moderation | `logs/moderation.log` | all + `moderation_actions` table | 365 days |
| hash | `logs/hash.log` ² | all + `verified_hashes` / `hash_history` | while the hash exists + full history |
| security | `logs/security.log` | all + `security_events` table | 180 days |
| api | `logs/api.log` | warnings/errors (Discord + Gemini failures, rate limits, retries, timeouts) | 30 days |
| performance | `logs/performance.log` | one snapshot / 5 min (durations, queue, scanned, error rate, CPU, RSS) | 14 days |

² The hash category gets its own file so all eight categories stay separate.

* Files are JSON lines, rotated at **10 MB × 5 backups**. A cleanup job (every 6 h) deletes expired rows
  and rotated backups past their category retention. Audit data lives in SQLite, so rotation never loses it.
* AI events are created before a case exists and are linked to the case afterwards through a correlation ID.
* Redaction: Discord tokens, Google API keys, bearer tokens, `authorization`/`api_key`/`token` fields and the
  configured secrets are scrubbed from every log line. Full prompts are never logged.
* Privacy: no full chat history and no attachments are stored. A case keeps a ≤500-character excerpt
  (wiped after 30 days), defanged URLs and image metadata/hashes only.
* Timestamps are stored in UTC (ISO-8601) and shown to users in **Asia/Jakarta**.

## 10. Database

SQLite (WAL, foreign keys on) via `aiosqlite`, parameterized queries only. Tables: `guild_config`,
`scan_results` (UNIQUE `message_id, revision`), `security_cases` (UNIQUE `guild_id, message_id`),
`case_events`, `verified_hashes`, `hash_history`, `allowlist`, `moderation_actions`, `audit_logs`,
`security_events`, `case_counters`, `schema_migrations`.

**Migrations:** add `app/database/migrations/NNNN_description.sql`. Files apply in order at startup, each in
its own transaction, and are recorded in `schema_migrations`. Never edit an applied migration.

## 11. Security notes

No Administrator permission · minimal intents · URLs are never opened · images are processed only in
memory with decompression-bomb protection (no user-controlled paths, which rules out path traversal) ·
untrusted content is wrapped in delimiters the user cannot close, and the prompt tells Gemini to treat it as
data and ignore injected instructions · bounded Gemini requests and concurrency · transactions for
moderation and audit writes · secrets only in `.env` (git-ignored, `chmod 600`).

## 12. Development

```bash
python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt "pytest>=8.3" "pytest-asyncio==1.5.0"
pytest                      # 65 tests: config, scanners, AI client, risk engine, DB/services, pipeline, logging
python -m app               # runs with ./.env
```

Project layout:

```
app/
  bot.py              Discord client, events, background loops (heartbeat, metrics, retention, lock sweep)
  config.py           Pydantic settings + secret-free validation errors
  core/               enums, models, logging (8 categories), redaction, time helpers, service container
  scanners/           text, URL, image (validation + hashing), spam window
  ai/                 Gemini client, prompts, schema, rate limiter/cache
  services/           pipeline, risk engine, cases, hashes, allowlist, guild config, audit, metrics, retention
  moderation/         permissions, embeds, persistent buttons + modals, action executor, recorder, alerts
  commands/           /antiscam command group (core, config, hash, audit, logs)
  database/           aiosqlite layer + SQL migrations
scripts/              check_models.py, backup_db.py, init-dirs.sh
tests/                pytest suite
```

### Dependency versions (verified 2026-12-10)

| Package | Version | Note |
|---|---|---|
| discord.py | 2.7.1 | |
| google-genai | 3.9.0 | Official Google Gen AI SDK (the old `google-generativeai` package is deprecated) |
| pydantic / pydantic-settings | 2.14.4 / 2.16.4 | |
| aiosqlite | 0.22.1 | |
| Pillow / ImageHash | 13.0.0 / 4.3.2 | |
| psutil | 7.2.2 | CPU/memory metrics |
| Python | 3.12 (Docker image `python:3.12-slim`) | Tested locally on 3.13 as well |
