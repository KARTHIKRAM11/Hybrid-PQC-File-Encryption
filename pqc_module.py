import oqs

ALGORITHM = "ML-KEM-512"

def generate_keypair():
    kem = oqs.KeyEncapsulation(ALGORITHM)
    public_key = kem.generate_keypair()
    secret_key = kem.export_secret_key()
    return public_key, secret_key

def encapsulate(public_key):
    with oqs.KeyEncapsulation(ALGORITHM) as kem:
        ciphertext, shared_secret = kem.encap_secret(public_key)
    return ciphertext, shared_secret

def decapsulate(ciphertext, secret_key):
    with oqs.KeyEncapsulation(ALGORITHM, secret_key) as kem:
        shared_secret = kem.decap_secret(ciphertext)
    return shared_secret
