"""Symmetric encryption at rest for stored integration secrets using Fernet."""

from __future__ import annotations

import base64
import hashlib
import logging
import os
from pathlib import Path
from typing import TYPE_CHECKING

from cryptography.fernet import Fernet, InvalidToken

if TYPE_CHECKING:
    from app.config import AppConfig

logger = logging.getLogger("vulnpulse.crypto")

ENC_PREFIX = "enc:v1:"


def _normalize_fernet_key(raw: str) -> bytes:
    cleaned = raw.strip()
    try:
        decoded = base64.urlsafe_b64decode(cleaned.encode("ascii"))
        if len(decoded) == 32:
            # Verify Fernet accepts it
            Fernet(cleaned.encode("ascii"))
            return cleaned.encode("ascii")
    except Exception:
        pass
    digest = hashlib.sha256(b"vulnpulse-secret-v1:" + cleaned.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


class SecretBox:
    """Encrypts and decrypts individual string secrets with enc:v1: framing."""

    def __init__(self, fernet: Fernet, key_source: str):
        self._fernet = fernet
        self.key_source = key_source
        self._warned_corrupt = False

    @classmethod
    def from_config(cls, config: AppConfig, data_dir: Path) -> "SecretBox":
        env_key = (config.secret_key or "").strip()
        if env_key:
            return cls(Fernet(_normalize_fernet_key(env_key)), key_source="env")

        data_dir.mkdir(parents=True, exist_ok=True)
        key_path = data_dir / "secret.key"
        if key_path.exists():
            raw = key_path.read_text(encoding="utf-8").strip()
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass
            return cls(Fernet(_normalize_fernet_key(raw)), key_source="file")

        generated = Fernet.generate_key().decode("ascii")
        fd = os.open(str(key_path), os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(generated + "\n")
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

        logger.warning(
            "VULNPULSE_SECRET_KEY is not set; generated %s (mode 0600). "
            "Set VULNPULSE_SECRET_KEY in your environment and back up this key to keep stored secrets portable.",
            key_path,
        )
        return cls(Fernet(generated.encode("ascii")), key_source="file")

    @staticmethod
    def is_encrypted(value: str | None) -> bool:
        return isinstance(value, str) and value.startswith(ENC_PREFIX)

    def encrypt(self, value: str | None) -> str:
        if value is None:
            return ""
        text = str(value)
        if text == "":
            return ""
        if self.is_encrypted(text):
            return text
        token = self._fernet.encrypt(text.encode("utf-8")).decode("ascii")
        return f"{ENC_PREFIX}{token}"

    def decrypt(self, value: str | None) -> str:
        if value is None:
            return ""
        text = str(value)
        if not self.is_encrypted(text):
            return text
        token = text[len(ENC_PREFIX) :]
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except InvalidToken:
            if not self._warned_corrupt:
                logger.warning("Failed to decrypt stored secret (wrong VULNPULSE_SECRET_KEY or rotated key).")
                self._warned_corrupt = True
            return ""
