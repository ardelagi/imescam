from __future__ import annotations

import io
import os
from pathlib import Path

import pytest
from PIL import Image, ImageDraw

os.environ.setdefault("APP_ENV", "test")

from app.config import Settings, load_settings  # noqa: E402
from app.core.logging_setup import setup_logging  # noqa: E402
from app.database.db import Database  # noqa: E402
from app.services.audit import AuditService  # noqa: E402

BASE_ENV = {
    "discord_token": "test-discord-token-value",
    "discord_guild_id": 1357345255728480356,
    "moderator_role_ids": "111111111111111111,222222222222222222",
    "alert_channel_id": 333333333333333333,
    "gemini_api_key": "test-gemini-key-value",
    "gemini_model": "test-model-id",
}


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return load_settings(**BASE_ENV, log_dir=tmp_path / "logs", temp_dir=tmp_path / "tmp",
                         database_url=f"sqlite+aiosqlite:///{tmp_path / 'test.db'}", _env_file=None)


@pytest.fixture
async def db(tmp_path: Path):
    database = Database(tmp_path / "test.db")
    await database.connect()
    yield database
    await database.close()


@pytest.fixture
def audit(db: Database, tmp_path: Path) -> AuditService:
    setup_logging(tmp_path / "logs", "DEBUG", console=False)
    return AuditService(db)


def make_image(text: str = "FREE NITRO", size: tuple[int, int] = (400, 300), color: str = "purple") -> bytes:
    img = Image.new("RGB", size, color)
    draw = ImageDraw.Draw(img)
    for i in range(0, size[0], 40):
        draw.rectangle([i, 20, i + 20, 60], fill="white")
    draw.text((30, 120), text, fill="yellow")
    draw.ellipse([250, 150, 350, 250], fill="orange")
    out = io.BytesIO()
    img.save(out, format="PNG")
    return out.getvalue()
