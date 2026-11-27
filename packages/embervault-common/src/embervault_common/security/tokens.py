"""Token generation, constant-time comparison, and token hashing utilities."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path
from typing import Literal


def resolve_env_or_file(env_var: str, file_env_var: str | None = None) -> str:
    """Resolve a secret or token from a *_FILE path or direct environment variable."""
    if file_env_var:
        file_path_str = os.environ.get(file_env_var, "").strip()
        if file_path_str:
            file_path = Path(file_path_str)
            if not file_path.is_file():
                raise RuntimeError(
                    f"Configuration error: file specified in {file_env_var}='{file_path_str}' does not exist."
                )
            return file_path.read_text(encoding="utf-8").strip()
    return os.environ.get(env_var, "").strip()


def extract_bearer_token(auth_header: str | None) -> str:
    """Extract Bearer token from an Authorization header."""
    if not auth_header:
        return ""
    parts = auth_header.strip().split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return ""


def compare_tokens(token_a: str | bytes, token_b: str | bytes) -> bool:
    """Compare two authentication tokens or secrets in constant time.

    Mitigates side-channel timing attacks by delegating to hmac.compare_digest.
    Supports both str and bytes; strings are normalized to UTF-8 bytes before comparison.

    Args:
        token_a: First token.
        token_b: Second token.

    Returns:
        True if tokens are identically equal, False otherwise.
    """
    bytes_a = token_a.encode("utf-8") if isinstance(token_a, str) else token_a
    bytes_b = token_b.encode("utf-8") if isinstance(token_b, str) else token_b
    return hmac.compare_digest(bytes_a, bytes_b)


def generate_secure_token(nbytes: int = 32, encoding: Literal["urlsafe", "hex"] = "urlsafe") -> str:
    """Generate a cryptographically secure random token.

    Args:
        nbytes: Number of random bytes of entropy (default 32 bytes = 256 bits).
        encoding: Output encoding format ('urlsafe' base64 or 'hex').

    Returns:
        Secure random token string.
    """
    if nbytes < 16:
        raise ValueError(f"Token entropy must be at least 16 bytes (got {nbytes}).")

    if encoding == "urlsafe":
        return secrets.token_urlsafe(nbytes)
    elif encoding == "hex":
        return secrets.token_hex(nbytes)
    else:
        raise ValueError(f"Unsupported encoding '{encoding}'. Choose 'urlsafe' or 'hex'.")


def hash_token(token: str | bytes) -> str:
    """Compute a deterministic SHA-256 hex digest of a token.

    Used for storing hashed session tokens, API keys, or recovery tokens in the database,
    ensuring token values are not exposed in plaintext if the database is accessed.

    Args:
        token: The token string or bytes to hash.

    Returns:
        64-character lowercase hexadecimal SHA-256 digest.
    """
    token_bytes = token.encode("utf-8") if isinstance(token, str) else token
    return hashlib.sha256(token_bytes).hexdigest()
