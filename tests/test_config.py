import pytest

from app.config import ConfigError, load_settings
from tests.conftest import BASE_ENV


def test_valid_settings(settings):
    assert settings.discord_guild_id == 1357345255728480356
    assert settings.moderator_role_ids == [111111111111111111, 222222222222222222]
    assert settings.auto_delete_enabled is True
    assert settings.tz.key == "Asia/Jakarta"


def test_missing_required_values_do_not_leak_secrets():
    env = dict(BASE_ENV)
    env.pop("gemini_model")
    env["discord_token"] = "super-secret-token-123"
    with pytest.raises(ConfigError) as exc:
        load_settings(**env, _env_file=None)
    message = str(exc.value)
    assert "GEMINI_MODEL" in message
    assert "super-secret-token-123" not in message


def test_ai_auto_moderation_is_refused():
    with pytest.raises(ConfigError) as exc:
        load_settings(**BASE_ENV, ai_auto_moderation=True, _env_file=None)
    assert "moderator approval" in str(exc.value)


def test_monitor_mode_disables_auto_delete():
    s = load_settings(**BASE_ENV, moderation_mode="monitor", _env_file=None)
    assert s.auto_delete_enabled is False


def test_invalid_role_ids_rejected():
    env = dict(BASE_ENV, moderator_role_ids="abc,123")
    with pytest.raises(ConfigError):
        load_settings(**env, _env_file=None)


def test_non_sqlite_database_rejected():
    with pytest.raises(ConfigError):
        load_settings(**BASE_ENV, database_url="postgresql://x/y", _env_file=None)
