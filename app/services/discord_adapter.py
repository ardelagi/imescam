"""Converts discord.py objects into pipeline snapshots (keeps the pipeline Discord-agnostic)."""

from __future__ import annotations

import discord

from app.services.scan_pipeline import AttachmentRef, MessageSnapshot


def _parent_ids(channel: object) -> list[int]:
    ids: list[int] = []
    parent_id = getattr(channel, "parent_id", None)
    if parent_id:
        ids.append(parent_id)
    category_id = getattr(channel, "category_id", None)
    if category_id:
        ids.append(category_id)
    parent = getattr(channel, "parent", None)
    if parent is not None and getattr(parent, "category_id", None):
        ids.append(parent.category_id)
    return ids


def snapshot_from_message(message: discord.Message, *, trigger: str = "create") -> MessageSnapshot:
    author = message.author
    role_ids = [r.id for r in getattr(author, "roles", [])]
    embed_urls: list[str] = []
    for embed in message.embeds[:5]:
        for url in (embed.url, getattr(embed.author, "url", None)):
            if url and url not in embed_urls:
                embed_urls.append(url)

    attachments = [
        AttachmentRef(attachment_id=a.id, filename=a.filename, size=a.size, content_type=a.content_type,
                      reader=a.read)
        for a in message.attachments
    ]

    async def _delete() -> None:
        await message.delete()

    return MessageSnapshot(
        guild_id=message.guild.id if message.guild else 0,
        channel_id=message.channel.id,
        message_id=message.id,
        author_id=author.id,
        author_name=str(author),
        author_is_bot=bool(author.bot or message.webhook_id),
        content=message.content or "",
        channel_name=getattr(message.channel, "name", None),
        parent_channel_ids=_parent_ids(message.channel),
        author_role_ids=role_ids,
        account_created_at=author.created_at,
        mention_everyone=message.mention_everyone,
        embed_urls=embed_urls,
        attachments=attachments,
        jump_url=message.jump_url,
        trigger=trigger,
        delete=_delete,
    )
