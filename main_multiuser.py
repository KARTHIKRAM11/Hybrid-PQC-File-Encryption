import time
import os

from pqc_module   import generate_keypair, encapsulate, decapsulate
from aes_module   import derive_aes_key, encrypt_data, decrypt_data
from file_handler import read_file, write_file, write_encrypted_file, read_encrypted_file
from rsa_module   import generate_rsa_keypair, rsa_encrypt, rsa_decrypt

# ── NEW: multi-user imports ──────────────────────────────────────────────────
from user    import register_user, login_user
from session import create_session, get_session, destroy_session


def encrypt_file_for_user(session_token: str, input_file: str, output_file: str):
    """
    Encrypt a file. Requires a valid session token.
    The user_id from the session is embedded in the metadata header.
    """
    # ── 1. Validate session ──────────────────────────────────────────────────
    session = get_session(session_token)
    if not session:
        print("[Error] Invalid or expired session. Please log in.")
        return

    user_id  = session["user_id"]
    username = session["username"]
    print(f"\n[Auth] Encrypting as user: {username} ({user_id})\n")

    total_start = time.time()

    # ── 2. ML-KEM key generation ─────────────────────────────────────────────
    start = time.time()
    public_key, secret_key = generate_keypair()
    print(f"Keypair generated in {time.time() - start:.6f}s  "
          f"(pub={len(public_key)}B, sec={len(secret_key)}B)")

    # ── 3. Encapsulation ─────────────────────────────────────────────────────
    start = time.time()
    ciphertext_kem, shared_secret_enc = encapsulate(public_key)
    print(f"Encapsulation done in {time.time() - start:.6f}s  "
          f"(kem_ct={len(ciphertext_kem)}B)")

    # ── 4. Derive per-file AES key ───────────────────────────────────────────
    aes_key, salt = derive_aes_key(shared_secret_enc)

    # ── 5. Read plaintext file ───────────────────────────────────────────────
    data = read_file(input_file)
    print(f"Original file size: {len(data)} bytes")

    # ── 6. AES-GCM encrypt ───────────────────────────────────────────────────
    start = time.time()
    nonce, encrypted_data = encrypt_data(data, aes_key)
    print(f"AES-GCM Encryption: {time.time() - start:.6f}s")

    # ── 7. Write encrypted file with metadata ────────────────────────────────
    metadata = {
        "filename": os.path.basename(input_file),
        "user_id":  user_id,                     # ← real user_id from session
        "username": username,
        "aes_mode": "AES-256-GCM",
        "salt":     salt,
        "nonce":    nonce
    }
    write_encrypted_file(output_file, metadata, encrypted_data)
    print(f"Encrypted file size: {os.path.getsize(output_file)} bytes")

    # ── 8. Decapsulate & decrypt to verify ──────────────────────────────────
    start = time.time()
    shared_secret_dec = decapsulate(ciphertext_kem, secret_key)
    print(f"Decapsulation done in {time.time() - start:.6f}s")

    meta_read, ciphertext = read_encrypted_file(output_file)
    aes_key_dec, _        = derive_aes_key(shared_secret_dec, meta_read["salt"])

    start = time.time()
    decrypted_data = decrypt_data(meta_read["nonce"], ciphertext, aes_key_dec)
    print(f"AES-GCM Decryption: {time.time() - start:.6f}s")

    # write decrypted output
    out_name = output_file.replace(".bin", "_decrypted.txt")
    write_file(out_name, decrypted_data)

    print(f"\nTotal time: {time.time() - total_start:.6f}s")
    print(f"Decrypted file written → {out_name}")
    print(f"Metadata user_id in file: {meta_read['user_id']}")


def rsa_benchmark():
    """RSA benchmark — comparison module (Phase 4)."""
    print("\n=== RSA Hybrid Encryption Benchmark ===\n")
    start_total = time.time()

    start   = time.time()
    rsa_pub, rsa_priv = generate_rsa_keypair()
    print(f"RSA Keypair generated in {time.time() - start:.6f}s")

    aes_key = os.urandom(32)

    start     = time.time()
    rsa_cipher = rsa_encrypt(rsa_pub, aes_key)
    print(f"RSA Encryption Time: {time.time() - start:.6f}s  ({len(rsa_cipher)}B)")

    start         = time.time()
    decrypted_key = rsa_decrypt(rsa_priv, rsa_cipher)
    print(f"RSA Decryption Time: {time.time() - start:.6f}s")
    print(f"Total RSA Time: {time.time() - start_total:.6f}s")


# ── DEMO ─────────────────────────────────────────────────────────────────────
if __name__ == "__main__":

    print("=" * 55)
    print("  Hybrid PQC File Encryption — Multi-User Demo")
    print("=" * 55)

    # ── Register two users ───────────────────────────────────────────────────
    print("\n--- Registering users ---")
    r1 = register_user("alice", "alice_pass_123")
    r2 = register_user("bob",   "bob_pass_456")
    print(r1)
    print(r2)

    # ── Login ────────────────────────────────────────────────────────────────
    print("\n--- Logging in ---")
    login_result = login_user("alice", "alice_pass_123")
    print(login_result)

    if login_result["status"] == "ok":
        token = create_session(login_result["user_id"], login_result["username"])
        print(f"Session token: {token[:16]}...  (truncated)")

        # ── Encrypt a file as Alice ──────────────────────────────────────────
        print("\n--- Encrypting file as Alice ---")
        encrypt_file_for_user(token, "sample.txt", "alice_encrypted.bin")

        # ── Logout ───────────────────────────────────────────────────────────
        destroy_session(token)

    # ── Wrong password test ──────────────────────────────────────────────────
    print("\n--- Wrong password test ---")
    bad_login = login_user("alice", "wrong_password")
    print(bad_login)

    # ── Expired/invalid session test ─────────────────────────────────────────
    print("\n--- Invalid session test ---")
    fake_token = "this_is_not_a_real_token"
    encrypt_file_for_user(fake_token, "sample.txt", "should_not_exist.bin")

    # ── RSA benchmark ────────────────────────────────────────────────────────
    rsa_benchmark()
