import time
import os

from pqc_module import generate_keypair, encapsulate, decapsulate
from aes_module import derive_aes_key, encrypt_data, decrypt_data
from file_handler import read_file, write_file
from file_handler import read_file, write_file, write_encrypted_file, read_encrypted_file
from rsa_module import generate_rsa_keypair, rsa_encrypt, rsa_decrypt

def main():
    print("=== Hybrid PQC File Encryption with AES-256-GCM ===\n")

    total_start = time.time()

    # ---------------- KEY GENERATION ----------------
    start = time.time()
    public_key, secret_key = generate_keypair()
    end = time.time()

    print(f"Keypair generated in {end - start:.6f} seconds")
    print(f"Public Key Size: {len(public_key)} bytes")
    print(f"Secret Key Size: {len(secret_key)} bytes\n")

    # ---------------- ENCAPSULATION ----------------
    start = time.time()
    ciphertext_kem, shared_secret_enc = encapsulate(public_key)
    end = time.time()

    print(f"Encapsulation completed in {end - start:.6f} seconds")
    print(f"KEM Ciphertext Size: {len(ciphertext_kem)} bytes\n")

    # ---------------- KEY DERIVATION ----------------
    aes_key, salt = derive_aes_key(shared_secret_enc)

    # ---------------- FILE READ ----------------
    data = read_file("sample.txt")
    print(f"Original File Size: {len(data)} bytes\n")

    # ---------------- AES-GCM ENCRYPTION ----------------
    start = time.time()
    nonce, encrypted_data = encrypt_data(data, aes_key)
    end = time.time()

    print(f"AES-GCM Encryption Time: {end - start:.6f} seconds")

    # Store as: [salt (16)] + [nonce (12)] + [ciphertext+tag]
    metadata = {
    "filename": "sample.txt",
    "user_id": "user1",
    "aes_mode": "AES-256-GCM",
    "salt": salt,
    "nonce": nonce
    }

    write_encrypted_file("encrypted.bin", metadata, encrypted_data)

    encrypted_size = os.path.getsize("encrypted.bin")
    print(f"Encrypted File Size: {encrypted_size} bytes\n")

    # ---------------- DECAPSULATION ----------------
    start = time.time()
    shared_secret_dec = decapsulate(ciphertext_kem, secret_key)
    end = time.time()

    print(f"Decapsulation completed in {end - start:.6f} seconds\n")

    # ---------------- FILE READ (Encrypted) ----------------
    metadata, ciphertext = read_encrypted_file("encrypted.bin")

    salt = metadata["salt"]
    nonce = metadata["nonce"]

    print(f"Decrypting file: {metadata['filename']}")
    print(f"User ID: {metadata['user_id']}")
    print(f"AES Mode: {metadata['aes_mode']}\n")

    # Derive AES key again using same salt
    aes_key_dec, _ = derive_aes_key(shared_secret_dec, salt)

    # ---------------- AES-GCM DECRYPTION ----------------
    start = time.time()
    decrypted_data = decrypt_data(nonce, ciphertext, aes_key_dec)
    end = time.time()

    print(f"AES-GCM Decryption Time: {end - start:.6f} seconds")

    write_file("decrypted.txt", decrypted_data)

    total_end = time.time()

    print("\nFile decrypted successfully.")
    print(f"Total Execution Time: {total_end - total_start:.6f} seconds")


if __name__ == "__main__":
    main()
print("\n=== RSA Hybrid Encryption Benchmark ===\n")

start_total = time.time()

# RSA Key Generation
start = time.time()
rsa_pub, rsa_priv = generate_rsa_keypair()
end = time.time()
print(f"RSA Keypair generated in {end - start:.6f} seconds")

# Generate random AES key (simulate hybrid)
aes_key = os.urandom(32)

# Encrypt AES key using RSA
start = time.time()
rsa_cipher = rsa_encrypt(rsa_pub, aes_key)
end = time.time()
print(f"RSA Encryption Time (Key Encapsulation): {end - start:.6f} seconds")
print(f"RSA Ciphertext Size: {len(rsa_cipher)} bytes")

# Decrypt AES key
start = time.time()
decrypted_key = rsa_decrypt(rsa_priv, rsa_cipher)
end = time.time()
print(f"RSA Decryption Time (Key Decapsulation): {end - start:.6f} seconds")

end_total = time.time()

print(f"\nTotal RSA Execution Time: {end_total - start_total:.6f} seconds")
