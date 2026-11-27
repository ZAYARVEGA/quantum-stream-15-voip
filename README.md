<a id="readme-top"></a>

<div align="center">

# QUANTUM-VoIP-15

### Encrypted peer-to-peer voice calls powered by QUANTUM-STREAM-15, an original 15-step stream cipher

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![PySide6](https://img.shields.io/badge/UI-PySide6-41CD52?style=for-the-badge&logo=qt&logoColor=white)](https://doc.qt.io/qtforpython/)
[![Post-Quantum](https://img.shields.io/badge/Key%20Exchange-Kyber--1024%20%2F%20X25519-5A2D82?style=for-the-badge)](#how-the-app-works)

</div>

> This project started life as a group assignment for a university module on network and cloud security. The coursework asked for the analysis of established ciphers, the design of an original one, and a working implementation — this repository is that implementation, cleaned up and published on its own.

<details>
  <summary>Table of Contents</summary>
  <ol>
    <li><a href="#about-the-project">About The Project</a></li>
    <li><a href="#how-the-cipher-works">How The Cipher Works</a></li>
    <li><a href="#how-the-app-works">How The App Works</a></li>
    <li><a href="#getting-started">Getting Started</a>
      <ul>
        <li><a href="#prerequisites">Prerequisites</a></li>
        <li><a href="#installation">Installation</a></li>
      </ul>
    </li>
    <li><a href="#usage">Usage</a></li>
    <li><a href="#technical-specifications">Technical Specifications</a></li>
    <li><a href="#security-evaluation">Security Evaluation</a></li>
    <li><a href="#project-structure">Project Structure</a></li>
    <li><a href="#acknowledgments">Acknowledgments</a></li>
  </ol>
</details>

## About The Project

**QUANTUM-STREAM-15** is a symmetric stream cipher designed specifically for real-time voice communication over UDP, where low latency and tolerance for packet loss matter more than they do for file or disk encryption. It uses a 512-bit session key (giving 256 bits of security against a quantum adversary running Grover's algorithm) and pushes every audio frame through 15 distinct cryptographic transformations, each one borrowed and adapted from a well-studied cipher — AES, ChaCha20, DES and IDEA among them.

**QUANTUM-VoIP-15** is the application built around it: a peer-to-peer desktop app that uses the cipher to secure a live voice call and a text chat channel between two machines, with no server in the middle. Key exchange is done with Kyber-1024 (post-quantum) when available, falling back to X25519 automatically otherwise.

The two are shipped together in this repository because that's how the coursework required them to be delivered — a cipher is only as convincing as a real application that depends on it to keep a live conversation private.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## How The Cipher Works

Every 16-byte block of audio is run through all 15 steps below, each one adding a different kind of non-linearity or diffusion so that no single algebraic structure (XOR, substitution, modular arithmetic, permutation…) describes the whole transformation:

| # | Step | Idea borrowed from |
|---|------|---------------------|
| 1 | Memory-hard key derivation | scrypt / Argon2-style sequential memory chain |
| 2 | XOR with the 512-bit session key | One-time-pad style key mixing |
| 3 | Data-dependent S-Box substitution | AES SubBytes |
| 4 | MDS matrix multiplication (GF(257)) | AES MixColumns |
| 5 | XOR with a rotated key | Key-schedule mixing |
| 6 | Data-dependent bit rotation | ChaCha20 rotation |
| 7 | Alternative S-Box | AES (second table, extra confusion) |
| 8 | Feistel round with SHA-256 | DES-style Feistel network |
| 9 | Modular multiplication mod 65537 | IDEA |
| 10 | Bit permutation (P-Box) | DES permutation |
| 11 | XOR with a running history hash | Chained/CBC-style state dependency |
| 12 | CTR (counter) mode mixing | Stream-cipher counter mode |
| 13 | Conditional nibble swap | Data-dependent branching |
| 14 | Keyed, rotating S-Box | AES SubBytes variant |
| 15 | XOR with timestamp + packet number | Anti-replay / nonce mixing |

A couple of the steps worth calling out specifically:

- **Step 1** derives a unique 16-byte key for *every single packet* from the 512-bit session key, a per-call nonce and the packet number, using a sequential, non-parallelizable memory chain (256 iterations) followed by a non-linear extraction that mixes XOR and modular addition. In practice this means roughly 180,000 independently-keyed frames per hour-long call, so no two packets ever share key material — a form of forward secrecy at the packet level.
- **Step 9** multiplies each byte by a value derived from that packet's key, modulo the Fermat prime 65537, then reduces back into byte range. Multiplication diffuses bit changes far more aggressively than XOR or rotation alone; measured avalanche effect across the full 15-step cipher came out at **56.2%**, above the 50% threshold generally considered healthy for a well-diffusing design.

The cipher runs in a stream-cipher wrapper (CTR-style, step 12) so that audio frames can be encrypted and decrypted independently — if a UDP packet is dropped, the next one still decrypts correctly without needing to replay or resync anything.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## How The App Works

QUANTUM-VoIP-15 is a single desktop application (PySide6) with three things going on at once:

- **Encrypted voice calls** — the microphone is captured in 20ms frames (640 bytes = 40 cipher blocks), encrypted, and sent over UDP; the other side decrypts and plays it back in real time. Mute and Deafen buttons are available without breaking the keystream: muting sends encrypted silence instead of pausing the stream, so the packet sequence (and therefore the cipher state) never desyncs.
- **Text chat**, in both encrypted and plaintext modes, over the same TCP connection used for the handshake.
- **Secure local peer discovery** — a UDP broadcast service that announces a machine's presence on the local network, encrypted with a key derived from a shared network password (PBKDF2-HMAC-SHA256, 100,000 iterations), so peers can find each other without typing IP addresses.

There's also a **Crypto Lab** tab, separate from the call itself, that exists purely to demonstrate the cipher: type or paste some text (or generate random bytes), run it through encryption or decryption, and step through all 15 transformations one at a time, inspecting the block state in hex at every stage. This is the "step-by-step worked example" the coursework asked for, built as an interactive tool rather than a static diagram.

Before any audio flows, the two peers perform a key exchange over TCP — Kyber-1024 if the optional post-quantum library is installed, X25519 (ECDH) otherwise — and derive the 512-bit session key and nonce from the shared secret via SHA-512-based HKDF.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Getting Started

### Prerequisites

The audio backend (`sounddevice`) needs PortAudio available on the system.

```sh
# Debian/Ubuntu
sudo apt install -y portaudio19-dev

# Arch
sudo pacman -S portaudio

# macOS
brew install portaudio
```

### Installation

1. Clone the repo
   ```sh
   git clone https://github.com/<your-username>/quantum-stream-15-voip.git
   cd quantum-stream-15-voip
   ```
2. Install the Python dependencies
   ```sh
   pip install -r requirements.txt
   ```
3. *(Optional, recommended)* install [liboqs](https://github.com/open-quantum-safe/liboqs) and [liboqs-python](https://github.com/open-quantum-safe/liboqs-python) to enable Kyber-1024 key exchange. Without it, the app automatically falls back to X25519 and logs a warning — everything still works.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Usage

Run the app on both machines:

```sh
python quantum_voip_15.py
```

- Peers on the same LAN running the app with the same network password will discover each other automatically; otherwise, enter the remote IP directly.
- Click **Call** on one side; the other side accepts the incoming call prompt.
- Use the **Crypto Lab** tab at any time (independently of an active call) to see the cipher transform sample data step by step.

Make sure the following ports are reachable between the two peers:

| Port | Protocol | Purpose |
|------|----------|---------|
| 5060 | TCP | Handshake, call signalling, chat |
| 5061 | UDP | Encrypted audio |
| 5062 | UDP | Local peer discovery (broadcast) |

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Technical Specifications

| Parameter | Value |
|---|---|
| Audio sample rate | 16 kHz, mono, 16-bit PCM |
| Frame size | 20 ms (640 bytes / 40 cipher blocks) |
| Cipher | QUANTUM-STREAM-15 (15-step stream cipher) |
| Session key | 512 bits |
| Post-quantum security margin | 256 bits |
| Key exchange | Kyber-1024 (post-quantum), X25519 fallback |
| Key derivation | SHA-512-based HKDF |
| Transport | UDP (audio, discovery), TCP (handshake, chat) |
| Measured avalanche effect | 56.2% |

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Security Evaluation

Being honest about this matters more than making it sound bulletproof, so:

**Strengths**
- Per-packet key derivation gives forward secrecy at the frame level.
- Mixes three algebraically incompatible structures (GF(2) bitwise ops, modular integer arithmetic mod 65537, and a SHA-256-based Feistel round), which resists being modelled as a single linear or algebraic system.
- Post-quantum key exchange available out of the box, with a safe fallback.
- Built for its actual use case: stream-cipher design tolerates UDP packet loss gracefully, unlike a block cipher in a mode that requires sequential blocks.

**Weaknesses**
- This is a student-designed cipher with no public cryptanalysis, no peer review, and no formal security proof. It has not been through the decades of attack-and-patch scrutiny that AES or ChaCha20 have.
- The 15 steps were chosen for educational breadth (to demonstrate understanding of several real techniques) rather than through a formal security-margin analysis of the kind used to justify, e.g., AES's number of rounds.
- Should not be used to protect anything that actually matters. Use AES-GCM, ChaCha20-Poly1305, or a maintained library for real-world traffic.

**Best application areas**: teaching cryptography, demonstrating how classic techniques (S-boxes, Feistel rounds, MDS matrices, modular arithmetic) combine in practice, and as a sandbox for experimenting with cipher design — not production security.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Project Structure

The application is currently a single file, organised internally into clearly separated sections (mirroring what would otherwise be separate modules):

```
quantum_voip_15.py
├── config            # Audio / network constants, protocol message tags
├── cipher             # S-boxes, MDS matrix, the 15-step block cipher, stream wrapper
├── handshake          # Kyber-1024 / X25519 key exchange, session key derivation
├── network            # Length-prefixed TCP framing, UDP audio transport
├── AudioCapture        # Microphone capture thread (sounddevice)
├── AudioPlayback       # Speaker playback thread (sounddevice)
├── TCPChatTransport    # Handshake + chat + call signalling over TCP
├── UDPAudioTransport   # Encrypted audio frames over UDP
├── SecurePeerDiscovery # Password-authenticated LAN broadcast discovery
├── VoIPApp             # Main window: call controls, chat, stats
└── CryptoLabWidget     # Interactive step-by-step cipher visualiser
```

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Acknowledgments

The cipher design draws technique-by-technique on the following publicly documented ciphers — none of their code is reused, only the ideas behind specific transformations:

* [AES (Rijndael)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197.pdf) — S-Box substitution, MDS matrix diffusion
* [ChaCha20](https://datatracker.ietf.org/doc/html/rfc8439) — bit rotation, counter-mode streaming
* [DES](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.46-3.pdf) — Feistel network structure, bit permutation
* [IDEA](https://en.wikipedia.org/wiki/International_Data_Encryption_Algorithm) — modular multiplication mod 2¹⁶+1
* [CRYSTALS-Kyber](https://pq-crystals.org/kyber/) via [liboqs](https://github.com/open-quantum-safe/liboqs) — post-quantum key exchange

<p align="right">(<a href="#readme-top">back to top</a>)</p>
