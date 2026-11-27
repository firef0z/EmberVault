"""Centralized cryptographic rotation service for EmberVault credentials."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from pydantic import SecretStr
from sqlalchemy import select

from embervault_common.observability import get_logger
from embervault_common.security.crypto import (
    DecryptionError,
    KeyNotFoundError,
    KeyRing,
    decrypt_blob,
    derive_or_normalize_key,
    encrypt_blob,
    extract_envelope_key_id,
)
from embervault_db.models.auth import Setting, UserMfaFactor
from embervault_db.repositories.notification_repository import NotificationRepository
from embervault_db.repositories.proxy_repository import ProxyRepository
from embervault_db.repositories.remote_repository import RemoteRepository
from embervault_db.repositories.user_repository import UserRepository

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

    from embervault_db.settings_store import SettingsStore

logger = get_logger("embervault_db.rotation")

LEGACY_DEFAULT_MASTER_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


def _reencrypt_blob_from_old_key(
    blob: bytes,
    *,
    candidate_aads: Sequence[bytes],
    entity_label: str,
    old_key_bytes: bytes,
    new_ring: KeyRing,
    target_key_id: str,
) -> bytes | None:
    """Re-encrypt *blob* from *old_key_bytes* to *new_ring* if not already readable by *new_ring*."""
    for aad in candidate_aads:
        try:
            decrypt_blob(blob, key_ring=new_ring, aad=aad)
            return None
        except (DecryptionError, KeyNotFoundError):
            continue

    blob_key_id = extract_envelope_key_id(blob)
    old_ring = KeyRing(keys={blob_key_id: old_key_bytes}, primary_key_id=blob_key_id)

    last_exc: Exception | None = None
    for aad in candidate_aads:
        try:
            plaintext = decrypt_blob(blob, key_ring=old_ring, aad=aad)
            return encrypt_blob(plaintext, key_ring=new_ring, key_id=target_key_id, aad=aad)
        except (DecryptionError, KeyNotFoundError) as exc:
            last_exc = exc

    raise DecryptionError(f"Failed to decrypt {entity_label}: {last_exc}") from last_exc


def migrate_credentials_master_key(
    session: Session,
    *,
    old_key: bytes | str | SecretStr,
    new_key: bytes | str | SecretStr,
    target_key_id: str = "v1",
) -> dict[str, int]:
    """Idempotently migrate encrypted DB records from *old_key* to *new_key*.

    Handles the common upgrade case where both keys share the same ``key_id`` (e.g. ``v1``).
    Records already decryptable with *new_key* are skipped without modification.
    """
    counts = {
        "remotes": 0,
        "proxies": 0,
        "notification_channels": 0,
        "mfa_factors": 0,
        "settings": 0,
        "total": 0,
    }
    old_key_bytes = derive_or_normalize_key(old_key)
    new_key_bytes = derive_or_normalize_key(new_key)
    if old_key_bytes == new_key_bytes:
        return counts

    new_ring = KeyRing(keys={target_key_id: new_key_bytes}, primary_key_id=target_key_id)

    for remote in RemoteRepository.list_remotes(session, include_disabled=True):
        if not remote.config_encrypted:
            continue
        updated = _reencrypt_blob_from_old_key(
            remote.config_encrypted,
            candidate_aads=(f"remote:{remote.id}".encode(),),
            entity_label=f"remote:{remote.id}",
            old_key_bytes=old_key_bytes,
            new_ring=new_ring,
            target_key_id=target_key_id,
        )
        if updated is not None:
            remote.config_encrypted = updated
            remote.rotated_at = datetime.now(UTC)
            counts["remotes"] += 1

    for proxy in ProxyRepository.get_all_proxies(session):
        if not proxy.token_encrypted:
            continue
        updated = _reencrypt_blob_from_old_key(
            proxy.token_encrypted,
            candidate_aads=(f"proxy:{proxy.id}".encode(),),
            entity_label=f"proxy:{proxy.id}",
            old_key_bytes=old_key_bytes,
            new_ring=new_ring,
            target_key_id=target_key_id,
        )
        if updated is not None:
            proxy.token_encrypted = updated
            counts["proxies"] += 1

    for channel in NotificationRepository.list_channels(session):
        if not channel.url_encrypted:
            continue
        updated = _reencrypt_blob_from_old_key(
            channel.url_encrypted,
            candidate_aads=(f"notification_channel:{channel.id}".encode(),),
            entity_label=f"notification_channel:{channel.id}",
            old_key_bytes=old_key_bytes,
            new_ring=new_ring,
            target_key_id=target_key_id,
        )
        if updated is not None:
            channel.url_encrypted = updated
            counts["notification_channels"] += 1

    for factor in session.scalars(select(UserMfaFactor)).all():
        if not factor.secret_encrypted:
            continue
        updated = _reencrypt_blob_from_old_key(
            factor.secret_encrypted,
            candidate_aads=(
                f"user-totp:{factor.user_id}".encode(),
                f"user_mfa:{factor.user_id}".encode(),
            ),
            entity_label=f"user_mfa_factor:{factor.user_id}",
            old_key_bytes=old_key_bytes,
            new_ring=new_ring,
            target_key_id=target_key_id,
        )
        if updated is not None:
            factor.secret_encrypted = updated
            counts["mfa_factors"] += 1

    stmt = select(Setting).where(Setting.value_encrypted.is_not(None))
    for setting in session.scalars(stmt).all():
        if not setting.value_encrypted:
            continue
        updated = _reencrypt_blob_from_old_key(
            setting.value_encrypted,
            candidate_aads=(f"setting:{setting.key}".encode(),),
            entity_label=f"setting:{setting.key}",
            old_key_bytes=old_key_bytes,
            new_ring=new_ring,
            target_key_id=target_key_id,
        )
        if updated is not None:
            setting.value_encrypted = updated
            counts["settings"] += 1

    counts["total"] = (
        counts["remotes"]
        + counts["proxies"]
        + counts["notification_channels"]
        + counts["mfa_factors"]
        + counts["settings"]
    )
    if counts["total"] > 0:
        session.flush()
    return counts


def rotate_all_credentials(
    session: Session,
    settings_store: SettingsStore | None = None,
    target_key_id: str | None = None,
) -> dict[str, int]:
    """Re-encrypt all envelope-encrypted secrets across all database tables.

    Iterates over:
      - RClone remotes (encrypted configurations)
      - Proxies (encrypted bearer tokens)
      - Notification channels (encrypted Apprise URLs)
      - User MFA factors (encrypted TOTP seeds)
      - Application settings (encrypted secret settings in database)

    Each entity is inspected and re-encrypted with `target_key_id` (or the default
    primary master key if None). Blobs already encrypted with the target key are skipped.

    Returns:
        dict[str, int]: Summary counts of re-encrypted records per category.
    """
    logger.info("credential_rotation_started", target_key_id=target_key_id or "primary")

    remotes_rotated = 0
    all_remotes = RemoteRepository.list_remotes(session, include_disabled=True)
    for remote in all_remotes:
        if RemoteRepository.reencrypt_remote(session, remote.id, new_key_id=target_key_id):
            remotes_rotated += 1

    proxies_rotated = 0
    all_proxies = ProxyRepository.get_all_proxies(session)
    for proxy in all_proxies:
        if ProxyRepository.reencrypt_proxy_token(session, proxy.id, new_key_id=target_key_id):
            proxies_rotated += 1

    channels_rotated = 0
    all_channels = NotificationRepository.list_channels(session)
    for channel in all_channels:
        if NotificationRepository.reencrypt_channel_url(
            session, channel.id, new_key_id=target_key_id
        ):
            channels_rotated += 1

    mfa_rotated = UserRepository.reencrypt_user_mfa_factors(session, new_key_id=target_key_id)

    settings_rotated = 0
    if settings_store is not None:
        settings_rotated = settings_store.reencrypt_secret_settings(new_key_id=target_key_id)

    total_rotated = (
        remotes_rotated + proxies_rotated + channels_rotated + mfa_rotated + settings_rotated
    )

    logger.info(
        "credential_rotation_completed",
        remotes=remotes_rotated,
        proxies=proxies_rotated,
        notification_channels=channels_rotated,
        mfa_factors=mfa_rotated,
        settings=settings_rotated,
        total=total_rotated,
    )

    return {
        "remotes": remotes_rotated,
        "proxies": proxies_rotated,
        "notification_channels": channels_rotated,
        "mfa_factors": mfa_rotated,
        "settings": settings_rotated,
        "total": total_rotated,
    }
