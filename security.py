"""
security.py
------------
Password hashing & salting for the Oakwood Life Center booking system.

Design notes (why this is "hash + salt", explicitly):

* A fresh, cryptographically random 16-byte salt is generated for every
  user with `secrets.token_bytes` (secrets, not `random`, because it is
  suitable for security-sensitive use).
* The password is never stored. Only PBKDF2-HMAC-SHA256(password, salt,
  200_000 iterations) is stored, as a hex string, alongside the salt
  (also hex).
* PBKDF2 with a high iteration count is deliberately slow, which is what
  makes brute-forcing / rainbow-table attacks impractical even if the
  database is stolen. Because every user has a different random salt,
  two users with the same password get completely different hashes, and
  precomputed rainbow tables become useless.
* Verification recomputes the hash from the supplied password + the
  stored salt and compares it to the stored hash using
  `secrets.compare_digest`, a constant-time comparison that avoids
  leaking timing information an attacker could use to guess the hash
  byte-by-byte.

Only Python's standard library is used (hashlib, secrets) so the app has
zero third-party dependencies for its core security feature.
"""

import hashlib
import secrets

# PBKDF2 tuning. 200,000 rounds of SHA-256 is in line with current
# OWASP guidance for PBKDF2-HMAC-SHA256 (OWASP recommends >= 600,000 for
# SHA-256 as of 2023-2024 guidance revisions; 200,000 is used here to
# keep local demo/dev logins responsive — raise PBKDF2_ITERATIONS for a
# production deployment).
PBKDF2_ITERATIONS = 200_000
SALT_BYTES = 16  # 128-bit salt
HASH_ALGORITHM = "sha256"


def hash_password(plain_password: str) -> tuple[str, str]:
    """
    Generate a new random salt and hash `plain_password` with it.

    Returns (salt_hex, hash_hex) — both are stored in the users table.
    """
    salt = secrets.token_bytes(SALT_BYTES)
    pwd_hash = hashlib.pbkdf2_hmac(
        HASH_ALGORITHM,
        plain_password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )
    return salt.hex(), pwd_hash.hex()


def verify_password(plain_password: str, salt_hex: str, hash_hex: str) -> bool:
    """
    Recompute the hash for `plain_password` using the stored salt and
    compare it to the stored hash in constant time.
    """
    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except (ValueError, TypeError):
        return False

    candidate = hashlib.pbkdf2_hmac(
        HASH_ALGORITHM,
        plain_password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )
    return secrets.compare_digest(candidate, expected)


def new_csrf_token() -> str:
    """A random, unguessable token used to protect forms against CSRF."""
    return secrets.token_urlsafe(32)
