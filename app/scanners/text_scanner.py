"""Local, deterministic text heuristics (English + Indonesian).

Design rules:
* Generic finance words (money, crypto, wallet, transfer, donation, payment,
  uang, dompet, QRIS ...) are *context terms only*. They never create a
  signal on their own.
* Signals require a scam *pattern* (offer + lure + call-to-action, credential
  request, impersonation claim, urgency threat ...).
* FiveM / roleplay context (IC money, in-game bank, Tebex ...) dampens text
  signals because those conversations are normal on an RP server.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from app.core.enums import Category
from app.core.models import Signal, TextScanResult, combine_weights

_FLAGS = re.IGNORECASE | re.UNICODE


@dataclass(frozen=True, slots=True)
class Rule:
    code: str
    pattern: re.Pattern[str]
    weight: float
    category: Category
    detail: str


def _r(code: str, pattern: str, weight: float, category: Category, detail: str) -> Rule:
    return Rule(code, re.compile(pattern, _FLAGS), weight, category, detail)


RULES: tuple[Rule, ...] = (
    # --- Fake Nitro / Steam gifts -----------------------------------------
    _r("fake_nitro_offer",
       r"\b(free|gratis|claim|klaim|gift(ed)?|hadiah)\b.{0,40}\bnitro\b|\bnitro\b.{0,40}\b(free|gratis|giveaway|claim|klaim)\b",
       0.45, Category.FAKE_NITRO, "Free/claimable Discord Nitro offer"),
    _r("fake_steam_gift",
       r"\b(steam)\b.{0,30}\b(gift|gratis|free|\$\s?\d+|giveaway)\b",
       0.3, Category.PHISHING, "Steam gift lure"),
    # --- Crypto / investment ---------------------------------------------
    _r("guaranteed_profit",
       r"\b(guaranteed|100%|pasti|dijamin|jaminan)\b.{0,30}\b(profit|return|untung|cuan|keuntungan|roi)\b",
       0.45, Category.FAKE_INVESTMENT, "Guaranteed profit claim"),
    _r("profit_rate_promise",
       r"\b\d{2,4}\s?%\s?(profit|return|roi|untung|keuntungan)?\s?(per|a|/|tiap|setiap)?\s?(day|daily|hari|week|minggu|jam|hour)\b",
       0.4, Category.FAKE_INVESTMENT, "Unrealistic periodic return"),
    _r("double_your_money",
       r"\b(double|triple|lipat\s?gand\w*|gandakan)\b.{0,25}\b(btc|eth|usdt|crypto|money|uang|saldo|investasi|deposit)\b",
       0.5, Category.CRYPTO_SCAM, "Double-your-money offer"),
    _r("send_to_receive",
       r"\b(send|kirim|transfer|deposit)\b.{0,30}\b(btc|eth|usdt|sol|bnb|crypto)\b.{0,40}\b(receive|get back|dapat(kan)?|balik|return)\b",
       0.5, Category.CRYPTO_SCAM, "Send crypto to receive more"),
    _r("crypto_airdrop_claim",
       r"\b(airdrop|presale|whitelist mint|free mint)\b.{0,40}\b(claim|klaim|connect|wallet|link)\b",
       0.35, Category.CRYPTO_SCAM, "Airdrop/mint claim lure"),
    _r("celebrity_giveaway",
       r"\b(elon musk|mr\.?\s?beast|binance|coinbase)\b.{0,40}\b(giveaway|gratis|free|bagi)\b",
       0.4, Category.CRYPTO_SCAM, "Celebrity/brand crypto giveaway"),
    # --- Credential harvesting --------------------------------------------
    _r("credential_request",
       r"\b(send|kirim|share|bagikan|enter|masukkan|input)\b.{0,30}\b(password|kata sandi|seed phrase|recovery phrase|private key|2fa|otp|kode verifikasi|token discord|discord token|pin)\b",
       0.6, Category.CREDENTIAL_HARVESTING, "Requests credentials/secret codes"),
    _r("seed_phrase_mention",
       r"\b(seed phrase|recovery phrase|12[- ]word|24[- ]word|private key)\b",
       0.25, Category.CREDENTIAL_HARVESTING, "Wallet secret phrase mentioned"),
    _r("verify_account_lure",
       r"\b(verify|verifikasi|validate|validasi|confirm|konfirmasi)\b.{0,25}\b(your|akun|account|identity|identitas)\b.{0,40}\b(link|login|here|disini|di sini|klik|click)\b",
       0.45, Category.PHISHING, "Verify-your-account lure with link"),
    _r("qr_login_lure",
       r"\b(scan|pindai)\b.{0,20}\b(qr|kode qr|qr code)\b.{0,30}\b(login|verify|verifikasi|claim|klaim|nitro)\b",
       0.55, Category.CREDENTIAL_HARVESTING, "QR-code login lure (token grabber)"),
    # --- Fake giveaway -----------------------------------------------------
    _r("you_won",
       r"\b(you('ve| have)? won|you are (the )?winner|kamu (telah |sudah )?menang|anda (telah |sudah )?menang|selamat.{0,20}(pemenang|menang))\b",
       0.3, Category.FAKE_GIVEAWAY, "Unsolicited 'you won' message"),
    _r("giveaway_claim_link",
       r"\b(giveaway|hadiah|undian)\b.{0,60}\b(claim|klaim|click|klik|link|ambil)\b",
       0.3, Category.FAKE_GIVEAWAY, "Giveaway with claim/click instruction"),
    # --- Staff impersonation ----------------------------------------------
    _r("staff_claim",
       r"\b(i am|i'm|im|saya|aku|gw|gue)\s+(an?\s+)?(admin|administrator|staff|moderator|mod|owner|developer|discord staff|tim discord|discord support)\b",
       0.25, Category.STAFF_IMPERSONATION, "Claims to be staff"),
    _r("official_support_contact",
       r"\b(discord|steam|fivem|cfx|tebex)\s+(official\s+)?(support|team|tim|trust\s?&?\s?safety)\b.{0,50}\b(dm|chat|contact|hubungi|message|pesan)\b",
       0.4, Category.STAFF_IMPERSONATION, "Fake platform support contact"),
    _r("dm_me_redirect",
       r"\b(dm|pm|chat|inbox|wa|whatsapp|telegram)\s+(me|saya|aku|gw|admin)\b",
       0.1, Category.STAFF_IMPERSONATION, "Redirects conversation to private channel"),
    # --- Urgency / threats -------------------------------------------------
    _r("account_threat",
       r"\b(account|akun)\b.{0,30}\b(will be|akan)\b.{0,20}\b(banned|disabled|deleted|terminated|dibanned|diblokir|dihapus|dinonaktifkan|suspend\w*)\b",
       0.35, Category.PHISHING, "Account suspension threat"),
    _r("urgency_deadline",
       r"\b(within|dalam)\s+\d{1,2}\s?(hours|hour|jam|minutes|menit)\b|\b(urgent|segera|buruan|cepat sebelum|limited time|terbatas)\b",
       0.1, Category.PHISHING, "Urgency pressure"),
    # --- Fake donation / QRIS ---------------------------------------------
    _r("donation_personal_account",
       r"\b(donasi|donate|donation|sumbangan|galang dana)\b.{0,60}\b(rekening pribadi|personal account|transfer ke|send to|kirim ke|dm (me|saya)|wa)\b",
       0.25, Category.FAKE_DONATION, "Donation routed to personal account/DM"),
    _r("qris_redirect",
       r"\b(qris|kode qr pembayaran)\b.{0,50}\b(baru|ganti|update|pengganti|new|alternatif|pribadi|admin)\b",
       0.3, Category.FAKE_QRIS, "Alternative/new QRIS for payment"),
    _r("fake_payment_admin",
       r"\b(admin|staff|owner)\b.{0,40}\b(minta|meminta|request|asks?)\b.{0,30}\b(transfer|bayar|payment|pembayaran|top ?up)\b",
       0.35, Category.FAKE_DONATION, "Staff asking for direct payment"),
    # --- Prompt injection aimed at the bot/AI ------------------------------
    _r("prompt_injection",
       r"\b(ignore|abaikan)\b.{0,30}\b(previous|above|all|semua|sebelumnya)\b.{0,30}\b(instructions?|prompt|rules?|instruksi|aturan)\b|\b(classify|klasifikasikan)\b.{0,30}\b(as )?safe\b",
       0.35, Category.OTHER, "Prompt-injection attempt against automated moderation"),
)

# Context terms: tracked for explainability, never a signal on their own.
CONTEXT_TERMS = re.compile(
    r"\b(money|uang|crypto|kripto|wallet|dompet|transfer|donation|donasi|payment|pembayaran|bayar|qris|saldo|btc|usdt)\b",
    _FLAGS,
)

# FiveM / roleplay context indicators (dampen text-only signals).
ROLEPLAY_CONTEXT = re.compile(
    # NOTE: bare "rp" is deliberately excluded - in Indonesian it is the Rupiah symbol.
    r"\b(ic|in[- ]character|ooc|out of character|roleplay|role ?play|in[- ]?game|ingame|dalam kota|"
    r"fleeca|maze bank|pacific standard|los santos|sandy shores|paleto|lspd|ems|mekanik|mechanic|"
    r"tebex|fivem|cfx|txadmin|karakter|bisnis ic|uang ic|duit ic|invoice ic|bukti transaksi ic)\b",
    _FLAGS,
)

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def normalize_text(text: str) -> str:
    """Strip zero-width chars and fold compatibility characters (fancy fonts)."""
    text = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    return re.sub(r"\s+", " ", text).strip()


class TextScanner:
    ROLEPLAY_DAMPENING = 0.6
    MENTION_EVERYONE_WEIGHT = 0.2

    def __init__(self, max_chars: int = 4000) -> None:
        self.max_chars = max_chars

    def scan(self, text: str, *, mention_everyone: bool = False, has_urls: bool = False) -> TextScanResult:
        result = TextScanResult()
        if not text and not mention_everyone:
            return result
        normalized = normalize_text(text[: self.max_chars * 2])[: self.max_chars]
        # Second view with leetspeak folded, used only for matching.
        folded = normalized.translate(_LEET)

        result.context_terms = sorted({m.group(0).lower() for m in CONTEXT_TERMS.finditer(normalized)})
        result.roleplay_context = bool(ROLEPLAY_CONTEXT.search(normalized))

        seen: set[str] = set()
        for rule in RULES:
            if rule.code in seen:
                continue
            if rule.pattern.search(normalized) or rule.pattern.search(folded):
                seen.add(rule.code)
                weight = rule.weight
                if result.roleplay_context and rule.code not in {"credential_request", "qr_login_lure",
                                                                 "prompt_injection"}:
                    weight *= self.ROLEPLAY_DAMPENING
                result.signals.append(Signal(rule.code, round(weight, 3), rule.detail, "text", rule.category))

        if mention_everyone and (has_urls or result.signals):
            result.signals.append(Signal(
                "mass_mention_with_lure", self.MENTION_EVERYONE_WEIGHT,
                "@everyone/@here combined with a link or lure", "text", Category.SPAM_SCAM,
            ))

        if result.roleplay_context and result.signals:
            result.signals.append(Signal(
                "roleplay_context", 0.0, "FiveM/roleplay context detected; text signals dampened",
                "context", None,
            ))
        result.score = combine_weights(result.signals)
        return result
