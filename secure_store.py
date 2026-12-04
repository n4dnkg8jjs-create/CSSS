#!/usr/bin/env python3
"""
secure_store.py - encryption-at-rest helpers for the Content Sync service.

Format of an encrypted blob:
    MAGIC(4) | salt(16) | nonce(12) | ciphertext+GCM-tag

Key derivation: scrypt(passphrase, salt) -> 32-byte key.
Cipher:         AES-256-GCM (authenticated; tampering is detected on decrypt).

Without the passphrase the bytes are unrecoverable. There is no backdoor and
no recovery: if you lose the passphrase, you lose the data. That is the point.
"""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"CSS1"
SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32
SCRYPT_N = 2 ** 15  # cost factor
SCRYPT_R = 8
SCRYPT_P = 1


def derive_key(passphrase: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_bytes(data: bytes, passphrase: str) -> bytes:
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(passphrase, salt)
    ct = AESGCM(key).encrypt(nonce, data, None)
    return MAGIC + salt + nonce + ct


def decrypt_bytes(blob: bytes, passphrase: str) -> bytes:
    if blob[:4] != MAGIC:
        raise ValueError("Not a Content Sync encrypted file (bad magic).")
    salt = blob[4:4 + SALT_LEN]
    nonce = blob[4 + SALT_LEN:4 + SALT_LEN + NONCE_LEN]
    ct = blob[4 + SALT_LEN + NONCE_LEN:]
    key = derive_key(passphrase, salt)
    return AESGCM(key).decrypt(nonce, ct, None)  # raises InvalidTag on wrong key/tamper
