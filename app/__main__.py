"""Entry point: ``python -m app``."""

from __future__ import annotations

import asyncio
import contextlib
import signal
import sys

import discord

from app.config import ConfigError, load_settings
from app.core.logging_setup import get_logger, setup_logging
from app.core.enums import LogCategory
from app.services.audit import AuditService


async def run() -> int:
    try:
        settings = load_settings()
    except ConfigError as exc:
        # Secret-free message; logging may not be configured yet.
        print(str(exc), file=sys.stderr)
        with contextlib.suppress(Exception):
            from pathlib import Path
            setup_logging(Path("./logs"), "INFO", console=False)
            get_logger(LogCategory.SYSTEM).error("configuration_error", detail=str(exc))
        return 2

    setup_logging(settings.log_dir, settings.log_level, settings.log_max_bytes, settings.log_backup_count,
                  secrets=settings.secret_values())
    settings.temp_dir.mkdir(parents=True, exist_ok=True)
    audit = AuditService()

    from app.bot import AntiScamBot  # imported after logging is configured

    bot = AntiScamBot(settings, audit)
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)

    async def _runner() -> None:
        await bot.start(settings.discord_token.get_secret_value())

    runner = asyncio.create_task(_runner())
    stopper = asyncio.create_task(stop.wait())
    exit_code = 0
    try:
        done, _ = await asyncio.wait({runner, stopper}, return_when=asyncio.FIRST_COMPLETED)
        if runner in done and runner.exception() is not None:
            raise runner.exception()  # type: ignore[misc]
    except discord.LoginFailure:
        await audit.system("discord_login_failed", level="CRITICAL", reason="invalid DISCORD_TOKEN")
        exit_code = 3
    except discord.PrivilegedIntentsRequired:
        await audit.system("privileged_intent_missing", level="CRITICAL",
                           reason="enable MESSAGE CONTENT INTENT in the Discord developer portal")
        exit_code = 4
    except Exception:  # noqa: BLE001
        get_logger(LogCategory.SYSTEM).exception("fatal_error")
        exit_code = 1
    finally:
        await bot.close()
        for task in (runner, stopper):
            task.cancel()
        await asyncio.gather(runner, stopper, return_exceptions=True)
    return exit_code


def main() -> None:
    sys.exit(asyncio.run(run()))


if __name__ == "__main__":
    main()
