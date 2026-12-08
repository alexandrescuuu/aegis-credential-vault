#  Aegis Credential Vault

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![KDF](https://img.shields.io/badge/KDF-PBKDF2-purple?style=for-the-badge)
![Encryption](https://img.shields.io/badge/Encryption-AES--256-green?style=for-the-badge)
![Breach Check](https://img.shields.io/badge/Breach_Check-HIBP-red?style=for-the-badge)
![Tests](https://img.shields.io/badge/Tests-Passing-brightgreen?style=for-the-badge)

A local-first, zero-knowledge encrypted credential manager and password security auditor engineered in Python. Built with modern memory-hard key derivation, authenticated encryption, Shannon entropy analysis, and privacy-preserving breach detection.



##  Key Features

- **Zero-Knowledge Local Storage:** Credentials are encrypted entirely on-device into a tamper-evident JSON envelope (`vault.enc`). Master passwords are never stored or logged.
- **GPU-Resistant Key Derivation (`Argon2id`):** Derives a 256-bit symmetric key using `Argon2id` configured with **64 MB memory cost**, **3 time-cost iterations**, and **4 parallel lanes** to defeat ASIC/GPU brute-force attacks.
- **Authenticated Encryption (`AES-256-GCM`):** Protects vault payloads with fresh 96-bit CSPRNG nonces per write and Associated Authenticated Data (`aegis-vault-v1`), guaranteeing both confidentiality and integrity.
- **Privacy-Preserving Breach Audit (`k-Anonymity`):** Queries the *Have I Been Pwned* Pwned Passwords API by transmitting only the **first 5 hex characters** of the SHA-1 hash — plaintext passwords never leave the host machine.
- **Shannon Entropy & CSPRNG Generator:** Calculates effective keyspace bit-strength, flags character repetition, and generates cryptographically secure passwords via `secrets`.



##  Cryptographic Architecture

```text
┌─────────────────┐      ┌──────────────────────────┐      ┌─────────────────────┐
│ Master Password │ ───► │ Argon2id KDF             │ ───► │ 256-bit Session Key │
│ + 16B CSPRNG    │      │ (64MB RAM, t=3, p=4)     │      └──────────┬──────────┘
│   Random Salt   │      └──────────────────────────┘                 │
└─────────────────┘                                                   ▼
┌─────────────────┐      ┌──────────────────────────┐      ┌─────────────────────┐
│ JSON Credential │ ───► │ AES-256-GCM Encryption   │ ◄─── │ 12B CSPRNG Nonce +  │
│ Payload         │      │ (Authenticated Cipher)   │      │ AAD: aegis-vault-v1 │
└─────────────────┘      └────────────┬─────────────┘      └─────────────────────┘
                                      ▼
                         ┌──────────────────────────┐
                         │ vault.enc (JSON Envelope)│
                         └──────────────────────────┘
```






##  Threat Model & Security Guarantees

| Threat Vector | Mitigation |
| :--- | :--- |
| **Offline Brute-Force / GPU Cracking** | `Argon2id` memory-hardness (64 MB per derivation) severely bottlenecks parallel hardware cracking. |
| **Vault File Tampering / Bit-Flipping** | `AES-256-GCM` authentication tag verification (`InvalidTag`) rejects modified ciphertexts or metadata. |
| **Nonce Reuse** | Every `save()` operation generates a fresh 96-bit OS CSPRNG nonce (`os.urandom(12)`) and salt. |
| **Password Leak During Breach Check** | `k-Anonymity` range query reveals only a 20-bit hash prefix (`SHA1[:5]`) to the remote API. |



