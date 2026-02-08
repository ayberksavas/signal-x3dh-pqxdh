# Introduction to Cryptography - Term Project

CS 411/507, Sabanci University, Fall 2025

This repo contains my implementation of the Signal Protocol's key exchange mechanism across two project phases. Phase 2 implements the classical **X3DH** protocol and Phase 3 extends it to **PQXDH** by adding post-quantum security with Kyber-1024. There's also a bonus **Burmester-Desmedt** conference key agreement implementation for multi-party key establishment.

The client communicates with a university-hosted server that handles key storage and message relay.

## Structure

- `cs411phase2/` - Phase 2: X3DH protocol
- `cs411phase3/` - Phase 3: PQXDH protocol + conference keying

In each folder, the `*_Basics` file is the instructor-provided starter code (API wrappers), and the main `Client_Phase*.py` is my full implementation. The `sample_run_*.txt` files show the expected outputs.

## Phase 2 - X3DH Key Exchange

Implements the Extended Triple Diffie-Hellman key agreement protocol on Ed25519. The flow works like this:

1. **Identity Key (IK) registration** - Generate a long-term Ed25519 keypair, sign your student ID with it, register with the server, and verify via email.

2. **Signed Pre-Key (SPK) registration** - Generate a medium-term keypair, sign it with IK, and upload.

3. **One-Time Key (OTK) registration** - Generate 10 ephemeral keypairs. Each is authenticated with HMAC-SHA256 using a key derived from ECDH between your SPK and the server's public IK.

4. **X3DH session key derivation** - When sending a message, compute 4 DH shared secrets and hash them together:
   - T1 = DH(IK_sender, SPK_receiver)
   - T2 = DH(EK_sender, IK_receiver)
   - T3 = DH(EK_sender, SPK_receiver)
   - T4 = DH(EK_sender, OTK_receiver)
   - Ks = SHA3-256(T1 || T2 || T3 || T4 || "WhatsUpDoc")

5. **KDF chain** - For multi-message sessions, each message gets fresh encryption and HMAC keys derived from a ratcheting KDF chain (using SHA3-256 with domain separation strings).

6. **Encrypted messaging** - Messages are encrypted with AES-256-CTR and authenticated with HMAC-SHA256, transmitted as `nonce || ciphertext || MAC`.

## Phase 3 - PQXDH + Conference Keying

Builds on Phase 2 by adding post-quantum security. The main changes:

- **Kyber-1024 PQ One-Time Keys** - 10 Kyber keypairs are generated, signed with IK, and registered alongside the EC OTKs.
- **Hybrid session key** - The session key now includes the Kyber shared secret: `Ks = SHA3-256(T1 || T2 || T3 || T4 || PQ_shared_secret || "WhatsUpDoc")`. Even if EC is broken by a quantum computer, the PQ component keeps things secure.
- **PQ signature verification** - Both EC SPK and PQ OTK signatures are verified before establishing a session.

### Conference Key Agreement (Bonus)

Implements the Burmester-Desmedt protocol for 4-party key establishment. Each participant generates partial keys, exchanges them with neighbors, then computes a shared conference key that all 4 parties agree on.

## Dependencies

```bash
pip install ecpy pycryptodome requests kyber-py
```

- `ecpy` - Ed25519 curve operations
- `pycryptodome` - AES, SHA3, HMAC
- `requests` - server communication
- `kyber-py` - Kyber-1024 KEM (Phase 3 only)

## Running

```bash
# Phase 2
cd cs411phase2
python Client_Phase2.py

# Phase 3
cd cs411phase3
python Client_Phase3.py
```

Both scripts present an interactive menu. You'll need to set your `stuID` in the source file before running, and the server needs to be accessible (university network).

## Note

The server at `harpoon1.sabanciuniv.edu` is internal to Sabanci University and won't be reachable from outside. The code is meant to demonstrate the protocol implementation, not to be run standalone.
