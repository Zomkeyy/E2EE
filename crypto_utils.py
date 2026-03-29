# crypto_utils.py
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64

def _pad(b: bytes) -> bytes:
    pad_len = 16 - (len(b) % 16)
    return b + bytes([pad_len]) * pad_len

def _unpad(b: bytes) -> bytes:
    pad_len = b[-1]
    return b[:-pad_len]

def generate_aes_key(length: int = 16) -> bytes:
    """Generate AES key (16 bytes for AES-128)."""
    return get_random_bytes(length)

def encrypt(message: str, key: bytes) -> str:
    """Encrypt plaintext with AES-CBC; returns base64 string (iv+ciphertext)."""
    plaintext = message.encode()
    padded = _pad(plaintext)
    cipher = AES.new(key, AES.MODE_CBC)
    ct = cipher.encrypt(padded)
    out = cipher.iv + ct
    return base64.b64encode(out).decode()

def decrypt(enc_message: str, key: bytes) -> str:
    """Decrypt base64 AES-CBC payload and return plaintext."""
    raw = base64.b64decode(enc_message)
    iv = raw[:16]
    ct = raw[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    padded = cipher.decrypt(ct)
    plaintext = _unpad(padded)
    return plaintext.decode()
