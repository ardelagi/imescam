"""Persistent review buttons and confirmation modals.

Buttons are ``DynamicItem``s whose custom_id encodes ``action`` + ``case_id``,
so they keep working after a bot restart without storing view state.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

import discord

from app.core.enums import ModerationAction

if TYPE_CHECKING:
    from app.bot import AntiScamBot

ACTION_KEYS: dict[str, ModerationAction] = {
    "del": ModerationAction.DELETE_MESSAGE,
    "tmo": ModerationAction.TIMEOUT_MEMBER,
    "ban": ModerationAction.BAN_MEMBER,
    "fp": ModerationAction.FALSE_POSITIVE,
    "dis": ModerationAction.DISMISS_REPORT,
}
KEY_FOR_ACTION = {v: k for k, v in ACTION_KEYS.items()}
BUTTON_STYLE = {
    ModerationAction.DELETE_MESSAGE: (discord.ButtonStyle.secondary, "Delete Message", "🗑️"),
    ModerationAction.TIMEOUT_MEMBER: (discord.ButtonStyle.primary, "Timeout Member", "⏳"),
    ModerationAction.BAN_MEMBER: (discord.ButtonStyle.danger, "Ban Member", "🔨"),
    ModerationAction.FALSE_POSITIVE: (discord.ButtonStyle.success, "False Positive", "✅"),
    ModerationAction.DISMISS_REPORT: (discord.ButtonStyle.secondary, "Dismiss Report", "➖"),
}
HIGH_IMPACT = {ModerationAction.DELETE_MESSAGE, ModerationAction.TIMEOUT_MEMBER, ModerationAction.BAN_MEMBER}


class CaseActionButton(discord.ui.DynamicItem[discord.ui.Button[Any]],
                       template=r"ias:(?P<key>del|tmo|ban|fp|dis):(?P<case_id>IME-\d{8}-\d{6})"):
    def __init__(self, action: ModerationAction, case_id: str, *, disabled: bool = False) -> None:
        style, label, emoji = BUTTON_STYLE[action]
        super().__init__(discord.ui.Button(
            style=style, label=label, emoji=emoji, disabled=disabled,
            custom_id=f"ias:{KEY_FOR_ACTION[action]}:{case_id}",
        ))
        self.action = action
        self.case_id = case_id

    @classmethod
    async def from_custom_id(cls, interaction: discord.Interaction, item: discord.ui.Button[Any],
                             match: re.Match[str], /) -> "CaseActionButton":
        return cls(ACTION_KEYS[match["key"]], match["case_id"])

    async def callback(self, interaction: discord.Interaction) -> None:  # type: ignore[override]
        bot: AntiScamBot = interaction.client  # type: ignore[assignment]
        executor = bot.ctx.executor
        error, case = await executor.precheck(interaction, self.case_id, self.action)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return
        assert case is not None
        await interaction.response.send_modal(ActionModal(self.action, case))


def build_case_view(case_id: str, *, resolved: bool, auto_deleted: bool = False) -> discord.ui.View:
    view = discord.ui.View(timeout=None)
    for action in ACTION_KEYS.values():
        disabled = resolved or (action is ModerationAction.DELETE_MESSAGE and auto_deleted)
        view.add_item(CaseActionButton(action, case_id, disabled=disabled))
    return view


class ActionModal(discord.ui.Modal):
    """Confirmation step: every action requires a submitted modal; high-impact ones require a reason."""

    def __init__(self, action: ModerationAction, case: dict[str, Any]) -> None:
        title = {
            ModerationAction.DELETE_MESSAGE: "Confirm: delete message",
            ModerationAction.TIMEOUT_MEMBER: "Confirm: timeout member",
            ModerationAction.BAN_MEMBER: "Confirm: BAN member",
            ModerationAction.FALSE_POSITIVE: "Mark as false positive",
            ModerationAction.DISMISS_REPORT: "Dismiss report",
        }[action]
        super().__init__(title=f"{title} ({case['case_id']})"[:45], timeout=300)
        self.action = action
        self.case_id: str = case["case_id"]
        self.reason = discord.ui.TextInput(
            label="Reason", style=discord.TextStyle.paragraph, max_length=400,
            required=action in HIGH_IMPACT,
            placeholder="Why are you taking this action? (stored in the audit log)",
        )
        self.add_item(self.reason)
        self.duration: discord.ui.TextInput[Any] | None = None
        self.confirm: discord.ui.TextInput[Any] | None = None
        self.deactivate_hash: discord.ui.TextInput[Any] | None = None
        if action is ModerationAction.TIMEOUT_MEMBER:
            self.duration = discord.ui.TextInput(label="Duration in minutes (1-40320)", default="60",
                                                 max_length=5, required=True)
            self.add_item(self.duration)
        if action is ModerationAction.BAN_MEMBER:
            self.confirm = discord.ui.TextInput(label="Type BAN to confirm", max_length=3, required=True)
            self.add_item(self.confirm)
        if action is ModerationAction.FALSE_POSITIVE and case.get("hash_matched"):
            self.deactivate_hash = discord.ui.TextInput(
                label="Deactivate the matched verified hash? yes/no", default="yes", max_length=3, required=True)
            self.add_item(self.deactivate_hash)

    async def on_submit(self, interaction: discord.Interaction) -> None:  # type: ignore[override]
        bot: AntiScamBot = interaction.client  # type: ignore[assignment]
        duration: int | None = None
        if self.duration is not None:
            raw = self.duration.value.strip()
            if not raw.isdigit() or not 1 <= int(raw) <= 40320:
                await interaction.response.send_message("Duration must be 1-40320 minutes.", ephemeral=True)
                return
            duration = int(raw)
        if self.confirm is not None and self.confirm.value.strip().upper() != "BAN":
            await interaction.response.send_message("Ban cancelled - confirmation text did not match.",
                                                    ephemeral=True)
            return
        deactivate = self.deactivate_hash is not None and self.deactivate_hash.value.strip().lower().startswith("y")
        await interaction.response.defer(ephemeral=True, thinking=True)
        message = await bot.ctx.executor.execute(
            interaction, self.case_id, self.action, reason=self.reason.value.strip() or None,
            duration_minutes=duration, deactivate_hash=deactivate,
        )
        await interaction.followup.send(message, ephemeral=True)

    async def on_error(self, interaction: discord.Interaction, error: Exception) -> None:  # type: ignore[override]
        bot: AntiScamBot = interaction.client  # type: ignore[assignment]
        await bot.ctx.audit.system("modal_error", level="ERROR", case_id=self.case_id, error=type(error).__name__)
        if not interaction.response.is_done():
            await interaction.response.send_message("Something went wrong. Nothing was changed.", ephemeral=True)
