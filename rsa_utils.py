# rsa_utils.py
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
import base64

# Loads shared RSA files (created by generate_rsa_keys.py)
with open("client_private.pem", "rb") as f:
    _PRIVATE_KEY = RSA.import_key(f.read())

with open("client_public.pem", "rb") as f:
    _PUBLIC_KEY = RSA.import_key(f.read())

_rsa_pub = PKCS1_OAEP.new(_PUBLIC_KEY)
_rsa_priv = PKCS1_OAEP.new(_PRIVATE_KEY)

def rsa_encrypt_bytes(data: bytes) -> str:
    """Encrypt bytes with public key and return base64 string."""
    enc = _rsa_pub.encrypt(data)
    return base64.b64encode(enc).decode()

def rsa_decrypt_base64(b64str: str) -> bytes:
    """Decrypt base64-encoded RSA ciphertext and return bytes."""
    enc = base64.b64decode(b64str)
    return _rsa_priv.decrypt(enc)
