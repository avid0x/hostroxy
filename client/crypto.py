from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_nonce(length: int = 16) -> str:
    return base64.b64encode(os.urandom(length)).decode()


def compute_flag(nonce: str, timestamp: int, secret: str) -> str:
    salt = hashlib.sha256((secret + str(timestamp)).encode()).digest()
    body = f"{nonce}:{timestamp}".encode()
    digest = hmac.new(salt, body, hashlib.sha256).digest()
    return base64.b64encode(digest).decode()


def decrypt_shared_secret(cipher: str, iv: str, tag: str, secret: str, nonce: str) -> bytes:
    key_material = hashlib.sha256((secret + nonce).encode()).digest()
    aes = AESGCM(key_material)
    return aes.decrypt(
        base64.b64decode(iv),
        base64.b64decode(cipher) + base64.b64decode(tag),
        None,
    )


def derive_direction_keys(channel_key: bytes) -> Tuple[bytes, bytes]:
    c2s = hashlib.sha256(channel_key + b"c2s").digest()
    s2c = hashlib.sha256(channel_key + b"s2c").digest()
    return c2s, s2c


def load_public_key(pem: bytes) -> RSAPublicKey:
    return serialization.load_pem_public_key(pem)


def rsa_encrypt(data: bytes, public_key: RSAPublicKey) -> str:
    encrypted = public_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA1()),
            algorithm=hashes.SHA1(),
            label=None,
        ),
    )
    return base64.b64encode(encrypted).decode()


@dataclass
class AesMessage:
    iv: str
    cipher: str
    tag: str


def aes_encrypt(message: bytes, key: bytes) -> AesMessage:
    iv = os.urandom(12)
    aes = AESGCM(key)
    encrypted = aes.encrypt(iv, message, None)
    cipher = encrypted[:-16]
    tag = encrypted[-16:]
    return AesMessage(
        iv=base64.b64encode(iv).decode(),
        cipher=base64.b64encode(cipher).decode(),
        tag=base64.b64encode(tag).decode(),
    )


def aes_decrypt(message: AesMessage, key: bytes) -> bytes:
    aes = AESGCM(key)
    cipher = base64.b64decode(message.cipher)
    tag = base64.b64decode(message.tag)
    iv = base64.b64decode(message.iv)
    return aes.decrypt(iv, cipher + tag, None)
