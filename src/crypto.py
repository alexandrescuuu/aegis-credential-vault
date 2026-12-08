import base64
import json
import os
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32  # 256-bit AES key


def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derives a 256-bit encryption key using Argon2id (memory-hard KDF)."""
    return hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,  # 64 MB
        parallelism=4,
        hash_len=KEY_SIZE,
        type=Type.ID,
    )


def encrypt_vault(data: dict, master_password: str) -> str:
    """Encrypts a dictionary into a JSON envelope using AES-256-GCM."""
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(master_password, salt)

    aesgcm = AESGCM(key)
    plaintext = json.dumps(data).encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=b"aegis-vault-v1")

    envelope = {
        "v": 1,
        "kdf": "argon2id",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    return json.dumps(envelope, indent=2)


def decrypt_vault(envelope_raw: str, master_password: str) -> dict:
    """Decrypts and authenticates an AES-256-GCM vault envelope."""
    envelope = json.loads(envelope_raw)
    salt = base64.b64decode(envelope["salt"])
    nonce = base64.b64decode(envelope["nonce"])
    ciphertext = base64.b64decode(envelope["ciphertext"])

    key = derive_key(master_password, salt)
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=b"aegis-vault-v1")
    return json.loads(plaintext.decode("utf-8"))