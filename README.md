# 🔐 Hybrid Post-Quantum File Encryption System

A secure and future-ready file encryption system that integrates **Post-Quantum Cryptography (PQC)** with **AES-256-GCM**, along with a **performance comparison against RSA-based encryption**.

---

## 📌 Project Overview

This project implements a **hybrid cryptographic architecture** combining:

* 🔑 **ML-KEM (Post-Quantum Key Encapsulation)**
* 🔐 **AES-256-GCM (Authenticated Encryption)**
* 🔄 **RSA (Classical Cryptography Comparison)**
* 📊 **Performance Benchmarking**

The system ensures:

* **Confidentiality**
* **Integrity**
* **Authentication**
* **Quantum Resistance**

---

## 🚀 Features

* ✅ Post-Quantum Key Exchange using ML-KEM-512
* ✅ AES-256-GCM for secure file encryption
* ✅ Secure key derivation using HKDF (SHA-256)
* ✅ JSON-based metadata header for encrypted files
* ✅ RSA-based hybrid encryption for comparison
* ✅ Performance benchmarking (time + size metrics)
* ✅ End-to-end file encryption & decryption

---

## 🏗️ Architecture

```
PQC Flow:
ML-KEM → Shared Secret → HKDF → AES-256-GCM → File Encryption

RSA Flow:
RSA → AES Key → AES-256-GCM → File Encryption
```

---

## 📁 Project Structure

```
HybridPQC_Project/
│
├── main.py              # Main execution file
├── pqc_module.py        # ML-KEM implementation
├── aes_module.py        # AES-256-GCM encryption
├── rsa_module.py        # RSA encryption module
├── file_handler.py      # File + metadata handling
├── sample.txt           # Input file
├── encrypted.bin        # Encrypted output
├── decrypted.txt        # Decrypted output
```

---

## ⚙️ Installation

### 1️⃣ Clone Repository

```bash
git clone https://github.com/KARTHIKRAM11/Hybrid-PQC-File-Encryption.git
cd Hybrid-PQC-File-Encryption
```

---

### 2️⃣ Create Virtual Environment

```bash
python3 -m venv pqc-env
source pqc-env/bin/activate
```

---

### 3️⃣ Install Dependencies

```bash
pip install cryptography
pip install liboqs-python
```

---

## ▶️ Usage

Run the project:

```bash
python main.py
```

---

## 📊 Sample Output

```
=== Hybrid PQC File Encryption with AES-256-GCM ===

Keypair generated in 0.002971 seconds
Encapsulation completed in 0.000201 seconds

AES-GCM Encryption Time: 0.000773 seconds
File decrypted successfully.

=== RSA Hybrid Encryption Benchmark ===

RSA Keypair generated in 0.078745 seconds
RSA Encryption Time: 0.000516 seconds
RSA Decryption Time: 0.001495 seconds
```

---

## 📈 Performance Comparison

| Metric         | ML-KEM (PQC)   | RSA          |
| -------------- | -------------- | ------------ |
| Key Generation | Fast ⚡         | Slow 🐢      |
| Encryption     | Very Fast ⚡    | Moderate     |
| Decryption     | Very Fast ⚡    | Slower       |
| Security       | Quantum-safe ✅ | Not secure ❌ |

---

## 🔐 Security Features

* AES-256-GCM provides:

  * Confidentiality
  * Integrity (Authentication Tag)
* HKDF ensures strong key derivation
* ML-KEM ensures **quantum resistance**
* Structured metadata header improves file handling

---

## 📌 Metadata Format

Encrypted file contains:

```json
{
  "filename": "sample.txt",
  "user_id": "user1",
  "salt": "...",
  "nonce": "...",
  "aes_mode": "AES-256-GCM"
}
```

---

## 🎯 Applications

* Secure file storage
* Cloud encryption
* Military-grade communication
* Future-proof cryptographic systems

---


## 📚 Future Enhancements

* 📊 Graph-based performance visualization
* 👥 Multi-user support
* 📁 Multi-file encryption
* 🖥️ GUI (Tkinter / PyQt)
* 🔐 Password-based encryption mode

---

## ⭐ Acknowledgment

This project uses:

* `liboqs` for Post-Quantum Cryptography
* `cryptography` library for AES & RSA

---

## 📜 License

This project is for academic and research purposes.
