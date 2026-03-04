from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
import os


# ---------------- KEY DERIVATION ----------------
def derive_aes_key(shared_secret, salt=None):
    if salt is None:
        salt = os.urandom(16)

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,  # AES-256
        salt=salt,
        info=b"hybrid-pqc-aes-key",
        backend=default_backend()
    )

    return hkdf.derive(shared_secret), salt


# ---------------- AES-256 GCM ENCRYPT ----------------
def encrypt_data(data, key):
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # GCM standard nonce size

    ciphertext = aesgcm.encrypt(nonce, data, None)

    return nonce, ciphertext


# ---------------- AES-256 GCM DECRYPT ----------------
def decrypt_data(nonce, ciphertext, key):
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)
