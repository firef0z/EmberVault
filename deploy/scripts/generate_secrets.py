#!/usr/bin/env python3
"""Generate cryptographically secure secrets for EmberVault production deployment.

Usage:
    python deploy/scripts/generate_secrets.py [--output-dir deploy/secrets]
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import os
import secrets
from pathlib import Path


CONTAINER_SECRET_GID = 10001


def _apply_container_readable_permissions(file_path: Path) -> None:
    """Ensure secret file is readable by the UID/GID 10001 container user while protecting host access."""
    if not hasattr(os, "geteuid"):
        with contextlib.suppress(OSError):
            os.chmod(file_path, 0o600)
        return

    if os.geteuid() == 0:
        with contextlib.suppress(OSError, AttributeError):
            os.chown(file_path, 0, CONTAINER_SECRET_GID)
        with contextlib.suppress(OSError):
            os.chmod(file_path, 0o640)
    else:
        # Host confidentiality relies on output_dir having mode 0o700; 0o644 lets UID 10001 read bind-mounts.
        with contextlib.suppress(OSError):
            os.chmod(file_path, 0o644)


def generate_secrets(output_dir: Path, force: bool = False) -> None:
    """Generate production secret files if they do not exist."""
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        os.chmod(output_dir, 0o700)

    secrets_to_create = {
        "postgres_password.txt": secrets.token_urlsafe(32),
        "master_key.txt": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
        "secret_key.txt": secrets.token_hex(32),
        "internal_api_token.txt": secrets.token_urlsafe(48),
        "portal_secret_key.txt": secrets.token_hex(32),
        "proxy_1_token.txt": secrets.token_urlsafe(48),
        "proxy_2_token.txt": secrets.token_urlsafe(48),
    }

    for filename, secret_val in secrets_to_create.items():
        file_path = output_dir / filename
        if file_path.exists() and not force:
            _apply_container_readable_permissions(file_path)
            print(f"[EXISTS] {file_path} (use --force to overwrite)")
            continue

        payload = (secret_val + "\n").encode("utf-8")
        try:
            fd = os.open(file_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
        except OSError:
            file_path.write_bytes(payload)
        _apply_container_readable_permissions(file_path)
        print(f"[GENERATED] {file_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate EmberVault production secrets.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("deploy/secrets"),
        help="Target directory for secret files (default: deploy/secrets)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing secret files",
    )
    args = parser.parse_args()
    generate_secrets(args.output_dir, force=args.force)


if __name__ == "__main__":
    main()
