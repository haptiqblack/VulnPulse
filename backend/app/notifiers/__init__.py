"""Notifier plugin registry."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from app.models import ChannelTypeMeta
from app.notifiers.base import BaseNotifier
from app.notifiers.connectwise import ConnectWiseNotifier
from app.notifiers.email_smtp import SmtpEmailNotifier
from app.notifiers.teams import TeamsNotifier
from app.notifiers.telegram import TelegramNotifier
from app.notifiers.webhook import DiscordNotifier, GenericWebhookNotifier, SlackNotifier

if TYPE_CHECKING:
    from app.utils.crypto import SecretBox

NOTIFIER_REGISTRY: dict[str, BaseNotifier] = {
    TeamsNotifier.channel_type: TeamsNotifier(),
    SlackNotifier.channel_type: SlackNotifier(),
    DiscordNotifier.channel_type: DiscordNotifier(),
    TelegramNotifier.channel_type: TelegramNotifier(),
    GenericWebhookNotifier.channel_type: GenericWebhookNotifier(),
    ConnectWiseNotifier.channel_type: ConnectWiseNotifier(),
    SmtpEmailNotifier.channel_type: SmtpEmailNotifier(),
}


def get_notifier(channel_type: str) -> BaseNotifier | None:
    return NOTIFIER_REGISTRY.get((channel_type or "").strip().lower())


def list_channel_types() -> list[ChannelTypeMeta]:
    return [notifier.metadata() for notifier in NOTIFIER_REGISTRY.values()]


def encrypt_channel_config(
    box: SecretBox,
    channel_type: str,
    config: dict[str, Any],
) -> dict[str, Any]:
    notifier = get_notifier(channel_type)
    secret_keys = notifier.secret_keys() if notifier else set()
    out = dict(config or {})
    for key in secret_keys:
        val = out.get(key)
        if val is not None and str(val) != "":
            out[key] = box.encrypt(str(val))
    return out


def decrypt_channel_config(
    box: SecretBox,
    channel_type: str,
    raw_json_or_dict: str | dict[str, Any] | None,
) -> dict[str, Any]:
    if isinstance(raw_json_or_dict, dict):
        parsed = dict(raw_json_or_dict)
    elif isinstance(raw_json_or_dict, str) and raw_json_or_dict.strip():
        try:
            loaded = json.loads(raw_json_or_dict)
            parsed = loaded if isinstance(loaded, dict) else {}
        except json.JSONDecodeError:
            parsed = {}
    else:
        parsed = {}

    notifier = get_notifier(channel_type)
    secret_keys = notifier.secret_keys() if notifier else set()
    for key in secret_keys:
        val = parsed.get(key)
        if isinstance(val, str) and val != "":
            parsed[key] = box.decrypt(val)
    return parsed
