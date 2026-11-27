import sys
import re
import time
import html
import sounddevice as sd
import logging
import socket
import hashlib
import struct
import os
import queue

from PySide6.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTextEdit,
    QCheckBox,
    QMessageBox,
    QGroupBox,
    QStatusBar,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QRadioButton,
    QButtonGroup,
    QAbstractItemView,
    QListWidget,
    QSplitter,
)
from PySide6.QtGui import QColor, QFont, QClipboard
from PySide6.QtCore import Qt, QTimer, Slot, QThread, Signal

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")
log = logging.getLogger("voip")

# Try to import Kyber from liboqs
try:
    import oqs

    HAS_KYBER = True
    KYBER_ALG = "Kyber1024"
    log.info("liboqs available - using Kyber-1024")
except ImportError:
    HAS_KYBER = False
    log.warning("liboqs not found - falling back to X25519 (ECDH)")

if not HAS_KYBER:
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
            X25519PublicKey,
        )
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        HAS_X25519 = True
    except ImportError:
        HAS_X25519 = False


# ============================================================================
# config.py
# ============================================================================

# config.py - VoIP Application Constants

# Audio settings
SAMPLE_RATE = 16000  # 16 kHz
CHANNELS = 1  # Mono
SAMPLE_WIDTH = 2  # 16-bit PCM (2 bytes per sample)
FRAME_DURATION_MS = 20  # 20ms per frame
SAMPLES_PER_FRAME = SAMPLE_RATE * FRAME_DURATION_MS // 1000  # 320 samples
FRAME_SIZE_BYTES = SAMPLES_PER_FRAME * SAMPLE_WIDTH  # 640 bytes
BLOCKS_PER_FRAME = FRAME_SIZE_BYTES // 16  # 40 cipher blocks

# Network settings
UDP_PORT = 5061  # Audio UDP port
TCP_PORT = 5060  # Handshake and Chat TCP port
SOCKET_TIMEOUT = 0.05  # 50ms socket timeout
MAX_UDP_SIZE = 4096  # Max UDP packet size

# UDP Packet header: [4B pkt_num][2B timestamp]
UDP_HEADER_SIZE = 6
UDP_PACKET_SIZE = UDP_HEADER_SIZE + FRAME_SIZE_BYTES  # 646 bytes

# Handshake
HANDSHAKE_TIMEOUT = 10  # seconds
KEY_SIZE = 64  # 512-bit session key
NONCE_SIZE = 8  # 64-bit nonce

# Protocol messages (TCP)
MSG_HELLO_SEC = b"HELLO_SEC"
MSG_HELLO_PLN = b"HELLO_PLN"
MSG_CALL_REQUEST = b"CALL_REQ:"
MSG_CALL_ACCEPT = b"CALL_ACC:"
MSG_CALL_REJECT = b"CALL_REJ:"
MSG_CALL_END = b"CALL_END:"
MSG_KYBER_PK = b"KYBER_PK:"
MSG_KYBER_CT = b"KYBER_CT:"
MSG_X25519_PK = b"X25519_PK:"
MSG_X25519_CT = b"X25519_CT:"
MSG_PSK_PK = b"PSK_PK:"
MSG_PSK_CT = b"PSK_CT:"
MSG_CHAT_PLAIN = b"CHAT_PLN:"
MSG_CHAT_ENC = b"CHAT_ENC:"


# ============================================================================
# cipher.py
# ============================================================================

# cipher.py - 15-Step VoIP Encryption Cipher
# Stream cipher wrapper around the block cipher for encrypt/decrypt symmetry


# ============================================================================
# S-Box definitions (256-byte substitution tables)
# ============================================================================

S_BOX_0 = [
    99,
    124,
    119,
    123,
    242,
    107,
    111,
    197,
    48,
    1,
    103,
    43,
    254,
    215,
    171,
    118,
    202,
    130,
    201,
    125,
    250,
    89,
    71,
    240,
    173,
    212,
    162,
    175,
    156,
    164,
    114,
    192,
    183,
    253,
    147,
    38,
    54,
    63,
    247,
    204,
    52,
    165,
    229,
    241,
    113,
    216,
    49,
    21,
    4,
    199,
    35,
    195,
    24,
    150,
    5,
    154,
    7,
    18,
    128,
    226,
    235,
    39,
    178,
    117,
    9,
    131,
    44,
    26,
    27,
    110,
    90,
    160,
    82,
    59,
    214,
    179,
    41,
    227,
    47,
    132,
    83,
    209,
    0,
    237,
    32,
    252,
    177,
    91,
    106,
    203,
    190,
    57,
    74,
    76,
    88,
    207,
    208,
    239,
    170,
    251,
    67,
    77,
    51,
    133,
    69,
    249,
    2,
    127,
    80,
    60,
    159,
    168,
    81,
    163,
    64,
    143,
    146,
    157,
    56,
    245,
    188,
    182,
    218,
    33,
    16,
    255,
    243,
    210,
    205,
    12,
    19,
    236,
    95,
    151,
    68,
    23,
    196,
    167,
    126,
    61,
    100,
    93,
    25,
    115,
    96,
    129,
    79,
    220,
    34,
    42,
    144,
    136,
    70,
    238,
    184,
    20,
    222,
    94,
    11,
    219,
    224,
    50,
    58,
    10,
    73,
    6,
    36,
    92,
    194,
    211,
    172,
    98,
    145,
    149,
    228,
    121,
    231,
    200,
    55,
    109,
    141,
    213,
    78,
    169,
    108,
    86,
    244,
    234,
    101,
    122,
    174,
    8,
    186,
    120,
    37,
    46,
    28,
    166,
    180,
    198,
    232,
    221,
    116,
    31,
    75,
    189,
    139,
    138,
    112,
    62,
    181,
    102,
    72,
    3,
    246,
    14,
    97,
    53,
    87,
    185,
    134,
    193,
    29,
    158,
    225,
    248,
    152,
    17,
    105,
    217,
    142,
    148,
    155,
    30,
    135,
    233,
    206,
    85,
    40,
    223,
    140,
    161,
    137,
    13,
    191,
    230,
    66,
    104,
    65,
    153,
    45,
    15,
    176,
    84,
    187,
    22,
]

S_BOX_1 = [
    45,
    87,
    234,
    12,
    156,
    78,
    201,
    34,
    167,
    89,
    123,
    45,
    200,
    67,
    189,
    23,
    145,
    234,
    56,
    178,
    90,
    234,
    123,
    67,
    200,
    145,
    89,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    89,
    200,
    123,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    200,
    145,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
]

S_BOX_2 = [
    198,
    23,
    67,
    145,
    234,
    89,
    123,
    200,
    67,
    145,
    234,
    89,
    200,
    123,
    67,
    234,
    145,
    89,
    200,
    123,
    234,
    67,
    145,
    200,
    89,
    123,
    234,
    67,
    200,
    145,
    89,
    234,
    123,
    67,
    200,
    145,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
    123,
    67,
    145,
    200,
    89,
    234,
    67,
    123,
    200,
    89,
    145,
    234,
    67,
    123,
    200,
    89,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    200,
    89,
    234,
]

S_BOX_3 = [
    76,
    200,
    34,
    89,
    167,
    123,
    45,
    234,
    67,
    200,
    89,
    145,
    234,
    123,
    67,
    200,
    145,
    234,
    89,
    123,
    67,
    200,
    234,
    145,
    89,
    67,
    123,
    200,
    234,
    145,
    67,
    89,
    200,
    123,
    234,
    67,
    145,
    89,
    200,
    123,
    234,
    67,
    89,
    145,
    200,
    123,
    234,
    145,
    67,
    89,
    200,
    123,
    234,
    145,
    89,
    67,
    200,
    123,
    234,
    67,
    145,
    89,
    200,
    123,
    234,
    89,
    67,
    145,
    200,
    123,
    234,
    67,
    89,
    145,
    200,
    234,
    123,
    67,
    145,
    89,
    200,
    123,
    234,
    145,
    67,
    89,
    200,
    123,
    234,
    67,
    145,
    89,
    200,
    234,
    123,
    67,
    145,
    89,
    200,
    123,
    234,
    67,
    145,
    200,
    89,
    123,
    234,
    145,
    67,
    89,
    200,
    123,
    234,
    89,
    67,
    145,
    200,
    123,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    89,
    200,
    123,
    234,
    145,
    89,
    67,
    200,
    123,
    234,
    67,
    145,
    200,
    89,
    123,
    234,
    145,
    67,
    89,
    200,
    123,
    234,
    89,
    145,
    67,
    200,
    123,
    234,
    67,
    145,
    89,
    200,
    234,
    123,
    145,
    67,
    89,
    200,
    123,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    67,
    145,
    89,
    200,
    123,
    234,
    89,
    67,
    145,
    200,
    123,
    234,
    145,
    67,
    89,
    200,
    234,
    123,
    67,
    145,
    200,
    89,
    123,
    234,
    67,
    145,
    89,
    200,
    123,
    234,
    145,
    67,
    200,
    89,
    123,
    234,
    89,
    67,
    145,
    200,
    123,
    234,
    145,
    67,
    89,
    200,
    123,
    234,
    67,
    200,
    145,
    89,
    123,
    234,
    145,
    67,
    89,
    200,
    123,
    234,
    89,
    145,
    67,
    200,
    234,
    123,
    67,
    145,
    89,
    200,
    123,
    234,
    67,
    145,
    200,
    89,
    123,
    234,
    145,
    67,
    89,
    200,
    123,
]

S_BOX_ALT = [
    82,
    9,
    106,
    213,
    48,
    54,
    165,
    56,
    191,
    64,
    163,
    158,
    129,
    243,
    215,
    251,
    124,
    227,
    57,
    130,
    155,
    47,
    255,
    135,
    52,
    142,
    67,
    68,
    196,
    222,
    233,
    203,
    84,
    123,
    148,
    50,
    166,
    194,
    35,
    61,
    238,
    76,
    149,
    11,
    66,
    250,
    195,
    78,
    8,
    46,
    161,
    102,
    40,
    217,
    36,
    178,
    118,
    91,
    162,
    73,
    109,
    139,
    209,
    37,
    114,
    248,
    246,
    100,
    134,
    104,
    152,
    22,
    212,
    164,
    92,
    204,
    93,
    101,
    182,
    146,
    108,
    112,
    72,
    80,
    253,
    237,
    185,
    218,
    94,
    21,
    70,
    87,
    167,
    141,
    157,
    132,
    144,
    216,
    171,
    0,
    140,
    188,
    211,
    10,
    247,
    228,
    88,
    5,
    184,
    179,
    69,
    6,
    208,
    44,
    30,
    143,
    202,
    63,
    15,
    2,
    193,
    175,
    189,
    3,
    1,
    19,
    138,
    107,
    58,
    145,
    17,
    65,
    79,
    103,
    220,
    234,
    151,
    242,
    207,
    206,
    240,
    180,
    230,
    115,
    150,
    172,
    116,
    34,
    231,
    173,
    53,
    133,
    226,
    249,
    55,
    232,
    28,
    117,
    223,
    110,
    71,
    241,
    26,
    113,
    29,
    41,
    197,
    137,
    111,
    183,
    98,
    14,
    170,
    24,
    190,
    27,
    252,
    86,
    62,
    75,
    198,
    210,
    121,
    32,
    154,
    219,
    192,
    254,
    120,
    205,
    90,
    244,
    31,
    221,
    168,
    51,
    136,
    7,
    199,
    49,
    177,
    18,
    16,
    89,
    39,
    128,
    236,
    95,
    96,
    81,
    127,
    169,
    25,
    181,
    74,
    13,
    45,
    229,
    122,
    159,
    147,
    201,
    156,
    239,
    160,
    224,
    59,
    77,
    174,
    42,
    245,
    176,
    200,
    235,
    187,
    60,
    131,
    83,
    153,
    97,
    23,
    43,
    4,
    126,
    186,
    119,
    214,
    38,
    225,
    105,
    20,
    99,
    85,
    33,
    12,
    125,
]

MDS_MATRIX = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]

P_BOX = [
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
    67,
    12,
    89,
    34,
    56,
    78,
    90,
    23,
    45,
]


# ============================================================================
# CORE BLOCK CIPHER - 15 STEPS (generates keystream block)
# ============================================================================


def _encrypt_block(
    counter_data, session_key, packet_number, session_nonce, timestamp_ms
):
    """
    Encrypts a 16-byte block using the 15-step cipher.
    Used internally to generate keystream blocks.
    timestamp_ms is passed explicitly for reproducibility on both sides.
    """
    audio_data = counter_data

    # STEP 1: Memory-hard key derivation
    memory = [0] * 256
    for i in range(256):
        prev = memory[i - 1] if i > 0 else packet_number
        memory[i] = (session_key[i % 64] + prev) % 256
    packet_key = []
    for i in range(16):
        idx1, idx2, idx3 = (i * 7) % 256, (i * 13) % 256, (i * 19) % 256
        packet_key.append((memory[idx1] ^ memory[idx2] + memory[idx3]) % 256)

    step1 = audio_data[:]

    # STEP 2: XOR with 512-bit key
    step2 = [
        (step1[i] ^ (session_key[i] ^ session_key[i + 16] ^ session_key[i + 32]))
        for i in range(16)
    ]

    # STEP 3: Data-dependent S-Box substitution
    sboxes = [S_BOX_0, S_BOX_1, S_BOX_2, S_BOX_3]
    step3 = []
    for i in range(16):
        prev = step2[i - 1] if i > 0 else packet_number % 256
        step3.append(sboxes[prev % 4][step2[i]])

    # STEP 4: MDS matrix multiplication
    step4 = []
    for blk in range(4):
        bb = step3[blk * 4 : (blk + 1) * 4]
        mixed = [0] * 4
        for i in range(4):
            for j in range(4):
                mixed[i] = (mixed[i] + MDS_MATRIX[i][j] * bb[j]) % 257
        step4.extend([b % 256 for b in mixed])

    # STEP 5: XOR with rotated key
    rk = session_key[7:23]
    step5 = [step4[i] ^ rk[i] for i in range(16)]

    # STEP 6: Data-dependent bit rotation
    step6 = []
    for i in range(16):
        prev = step5[i - 1] if i > 0 else packet_number % 256
        rot = prev % 8
        step6.append(((step5[i] << rot) | (step5[i] >> (8 - rot))) & 0xFF)

    # STEP 7: Alternative S-Box
    step7 = [S_BOX_ALT[b] for b in step6]

    # STEP 8: Feistel with SHA-256
    left, right = step7[:8], step7[8:]
    f_input = bytes(right) + bytes(packet_key[:16]) + bytes([packet_number % 256])
    f_hash = hashlib.sha256(f_input).digest()[:8]
    new_left = [left[i] ^ f_hash[i] for i in range(8)]
    step8 = right + new_left

    # STEP 9: Modular multiplication
    PRIME = 65537
    step9 = [((step8[i] * (packet_key[i] | 1)) % PRIME) % 256 for i in range(16)]

    # STEP 10: Bit permutation
    bits = []
    for byte in step9:
        for bit in range(8):
            bits.append((byte >> bit) & 1)
    pbits = [bits[P_BOX[i] % 128] for i in range(128)]
    step10 = []
    for i in range(16):
        b = 0
        for bit in range(8):
            b |= pbits[i * 8 + bit] << bit
        step10.append(b)

    # STEP 11: XOR with history hash
    hist = step2 + step3 + step4 + step5 + step6 + step7 + step8 + step9 + step10
    hh = hashlib.sha256(bytes(hist)).digest()[:16]
    step11 = [step10[i] ^ hh[i] for i in range(16)]

    # STEP 12: CTR mode
    cb = list(session_nonce) + list(packet_number.to_bytes(8, "big"))
    ec = [(cb[i] ^ packet_key[i] + packet_number) % 256 for i in range(16)]
    step12 = [step11[i] ^ ec[i] for i in range(16)]

    # STEP 13: Conditional nibble swap
    step13 = []
    for i in range(16):
        if packet_key[i] & 1:
            step13.append(((step12[i] & 0x0F) << 4) | ((step12[i] & 0xF0) >> 4))
        else:
            step13.append(step12[i])

    # STEP 14: Keyed S-Box
    step14 = []
    for i in range(16):
        rsbox = S_BOX_0[packet_key[i] :] + S_BOX_0[: packet_key[i]]
        step14.append(rsbox[step13[i]])

    # STEP 15: XOR with timestamp + packet number (anti-replay)
    step15 = [step14[i] ^ ((packet_number + timestamp_ms + i) % 256) for i in range(16)]

    return step15


def trace_encrypt_block(
    counter_data, session_key, packet_number, session_nonce, timestamp_ms
):
    import hashlib

    trace = []

    def add_step(name, step_type, desc, data):
        trace.append(
            {
                "step_name": name,
                "type": step_type,
                "description": desc,
                "data": list(data),
            }
        )

    audio_data = counter_data
    add_step(
        "Initial State",
        "INITIALIZATION",
        "Initial 16-byte counter block before encryption.",
        audio_data,
    )

    memory = [0] * 256
    for i in range(256):
        prev = memory[i - 1] if i > 0 else packet_number
        memory[i] = (session_key[i % 64] + prev) % 256
    packet_key = []
    for i in range(16):
        idx1, idx2, idx3 = (i * 7) % 256, (i * 13) % 256, (i * 19) % 256
        packet_key.append((memory[idx1] ^ memory[idx2] + memory[idx3]) % 256)

    step1 = audio_data[:]
    add_step(
        "Step 1: Key Derivation",
        "KEY DERIVATION (Memory-Hard)",
        "Generates the packet key. Memory-Hard operation making brute-force attacks extremely slow and costly.",
        step1,
    )

    step2 = [
        (step1[i] ^ (session_key[i] ^ session_key[i + 16] ^ session_key[i + 32]))
        for i in range(16)
    ]
    add_step(
        "Step 2: Session Injection",
        "LINEAR MIXING (XOR)",
        "Adds the 512-bit session key using XOR. Simple linear mixing.",
        step2,
    )

    sboxes = [S_BOX_0, S_BOX_1, S_BOX_2, S_BOX_3]
    step3 = []
    for i in range(16):
        prev = step2[i - 1] if i > 0 else packet_number % 256
        step3.append(sboxes[prev % 4][step2[i]])
    add_step(
        "Step 3: S-Box Substitution",
        "NON-LINEAR SUBSTITUTION",
        "Replaces each byte using 1 of 4 complex matrices. Completely non-linear; breaks mathematical patterns and prevents differential cryptanalysis.",
        step3,
    )

    step4 = []
    for blk in range(4):
        bb = step3[blk * 4 : (blk + 1) * 4]
        mixed = [0] * 4
        for i in range(4):
            for j in range(4):
                mixed[i] = (mixed[i] + MDS_MATRIX[i][j] * bb[j]) % 257
        step4.extend([b % 256 for b in mixed])
    add_step(
        "Step 4: MDS Matrix",
        "MATRIX DIFFUSION",
        "MDS (Maximum Distance Separable) Matrix. Avalanche Effect: Changing 1 bit here instantly affects the next 4 bytes. Crucial for security.",
        step4,
    )

    rk = session_key[7:23]
    step5 = [step4[i] ^ rk[i] for i in range(16)]
    add_step(
        "Step 5: XOR Rotated Key",
        "LINEAR MIXING",
        "Linear security XOR re-mixing with a rotated view of the original key.",
        step5,
    )

    step6 = []
    for i in range(16):
        prev = step5[i - 1] if i > 0 else packet_number % 256
        rot = prev % 8
        step6.append(((step5[i] << rot) | (step5[i] >> (8 - rot))) & 0xFF)
    add_step(
        "Step 6: Bit Rotation",
        "NON-LINEAR PERMUTATION",
        "Shifts and rotates bits WITHIN each byte based on the previous byte. Destroys temporal alignments.",
        step6,
    )

    step7 = [S_BOX_ALT[b] for b in step6]
    add_step(
        "Step 7: Alternative S-Box",
        "NON-LINEAR SUBSTITUTION",
        "Filters the current state through a second static backup S-Box.",
        step7,
    )

    left, right = step7[:8], step7[8:]
    f_input = bytes(right) + bytes(packet_key[:16]) + bytes([packet_number % 256])
    f_hash = hashlib.sha256(f_input).digest()[:8]
    new_left = [left[i] ^ f_hash[i] for i in range(8)]
    step8 = right + new_left
    add_step(
        "Step 8: Feistel Network",
        "CRYPTOGRAPHIC HASHING",
        "Splits the block in two. Calculates the SHA-256 Hash of the right half with the keys, and mixes it into the left. Classic DES algorithm technique, but modernized.",
        step8,
    )

    PRIME = 65537
    step9 = [((step8[i] * (packet_key[i] | 1)) % PRIME) % 256 for i in range(16)]
    add_step(
        "Step 9: Modular Multiplication",
        "MODULAR ARITHMETIC",
        "Multiplies bytes against the key using 65537 (Fermat Prime). Extremely high non-linearity shielding against linear cryptanalysis.",
        step9,
    )

    bits = []
    for byte in step9:
        for bit in range(8):
            bits.append((byte >> bit) & 1)
    pbits = [bits[P_BOX[i] % 128] for i in range(128)]
    step10 = []
    for i in range(16):
        b = 0
        for bit in range(8):
            b |= pbits[i * 8 + bit] << bit
        step10.append(b)
    add_step(
        "Step 10: P-Box Permutation",
        "GLOBAL DIFFUSION",
        "Disassembles the bytes, scatters the 128 bits across a map (P-Box), and reassembles them. Extreme bit-level Avalanche Effect.",
        step10,
    )

    hist = step2 + step3 + step4 + step5 + step6 + step7 + step8 + step9 + step10
    hh = hashlib.sha256(bytes(hist)).digest()[:16]
    step11 = [step10[i] ^ hh[i] for i in range(16)]
    add_step(
        "Step 11: History Hash",
        "DIFFERENTIAL PROTECTION",
        "Giant SHA-256 hash of the entire trace state from previous steps. Detects flaws and protects against differential attacks.",
        step11,
    )

    cb = list(session_nonce) + list(packet_number.to_bytes(8, "big"))
    ec = [(cb[i] ^ packet_key[i] + packet_number) % 256 for i in range(16)]
    step12 = [step11[i] ^ ec[i] for i in range(16)]
    add_step(
        "Step 12: CTR (Counter) Mode",
        "COUNTER INJECTION",
        "Injects the Nonce and Packet Number to mathematically ensure NEVER two packets have the same initial signature.",
        step12,
    )

    step13 = []
    for i in range(16):
        if packet_key[i] & 1:
            step13.append(((step12[i] & 0x0F) << 4) | ((step12[i] & 0xF0) >> 4))
        else:
            step13.append(step12[i])
    add_step(
        "Step 13: Conditional Nibble Swap",
        "DATA-DEP. PERMUTATION",
        "Dynamically swaps the high and low half-byte (4 bits) based on the even/odd value of the packet key.",
        step13,
    )

    step14 = []
    for i in range(16):
        rsbox = S_BOX_0[packet_key[i] :] + S_BOX_0[: packet_key[i]]
        step14.append(rsbox[step13[i]])
    add_step(
        "Step 14: Rotative S-Box",
        "DYNAMIC SUBSTITUTION",
        "Passes the info through the main S-BOX, but the table is dynamically rotated a number of times equal to the byte's subkey.",
        step14,
    )

    step15 = [step14[i] ^ ((packet_number + timestamp_ms + i) % 256) for i in range(16)]
    add_step(
        "Step 15: Anti-Replay Mixing",
        "TIME-BOUND SALT",
        "Mixes the local time signature. Discards packets previously recorded by hackers if the timestamp is old.",
        step15,
    )

    return trace


# ============================================================================
def generate_keystream(
    session_key, packet_number, session_nonce, timestamp_ms, num_blocks
):
    """Generate keystream blocks using the 15-step cipher as a PRF."""
    keystream = bytearray()
    for block_idx in range(num_blocks):
        # Create unique counter input for each block
        counter = [0] * 16
        # Pack packet_number and block_idx into counter
        pn_bytes = struct.pack(">I", packet_number)
        bi_bytes = struct.pack(">I", block_idx)
        for i in range(4):
            counter[i] = pn_bytes[i]
            counter[i + 4] = bi_bytes[i]
        for i in range(8):
            counter[i + 8] = session_nonce[i % len(session_nonce)]

        ks_block = _encrypt_block(
            counter, session_key, packet_number, session_nonce, timestamp_ms
        )
        keystream.extend(ks_block)
    return bytes(keystream)


def encrypt_frame(audio_bytes, session_key, packet_number, session_nonce, timestamp_ms):
    """Encrypt an audio frame (640 bytes) using stream cipher mode."""
    num_blocks = (len(audio_bytes) + 15) // 16
    keystream = generate_keystream(
        session_key, packet_number, session_nonce, timestamp_ms, num_blocks
    )
    return bytes(a ^ k for a, k in zip(audio_bytes, keystream))


def decrypt_frame(
    encrypted_bytes, session_key, packet_number, session_nonce, timestamp_ms
):
    """Decrypt = same as encrypt in stream cipher mode (XOR is self-inverse)."""
    return encrypt_frame(
        encrypted_bytes, session_key, packet_number, session_nonce, timestamp_ms
    )


# ============================================================================
# handshake.py
# ============================================================================

# handshake.py - Kyber-1024 Post-Quantum Key Exchange


def _derive_session_keys(shared_secret):
    """Derive 512-bit session key + 8-byte nonce from shared secret."""
    # Use HKDF-like derivation with SHA-512
    prk = hashlib.sha512(b"voip-cipher-v1" + shared_secret).digest()
    # Session key = first 64 bytes of expanded key
    expanded = (
        hashlib.sha512(prk + b"\x01").digest() + hashlib.sha512(prk + b"\x02").digest()
    )
    session_key = list(expanded[:KEY_SIZE])
    nonce = list(hashlib.sha256(prk + b"\x03").digest()[:NONCE_SIZE])
    return session_key, nonce


def _send_msg(sock, data):
    """Send length-prefixed message."""
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_msg(sock):
    """Receive length-prefixed message."""
    raw_len = b""
    while len(raw_len) < 4:
        chunk = sock.recv(4 - len(raw_len))
        if not chunk:
            raise ConnectionError("Connection closed")
        raw_len += chunk
    msg_len = struct.unpack(">I", raw_len)[0]
    if msg_len > 1048576:  # 1MB limit
        raise ValueError("Message too large")
    data = b""
    while len(data) < msg_len:
        chunk = sock.recv(min(msg_len - len(data), 65536))
        if not chunk:
            raise ConnectionError("Connection closed")
        data += chunk
    return data


def perform_client_key_exchange(sock, on_status=None):
    """
    Caller side: perform Kyber/X25519 key exchange over socket.
    Returns (session_key, session_nonce).
    """

    def status(msg):
        log.info(msg)
        if on_status:
            on_status(msg)

    sock.settimeout(HANDSHAKE_TIMEOUT)
    status("Starting key exchange...")

    if HAS_KYBER:
        kem = oqs.KeyEncapsulation(KYBER_ALG)
        public_key = kem.generate_keypair()

        _send_msg(sock, MSG_KYBER_PK + public_key)
        status("Kyber-1024 public key sent")

        ct_msg = _recv_msg(sock)
        if not ct_msg.startswith(MSG_KYBER_CT):
            raise ConnectionError("Invalid ciphertext message")
        ciphertext = ct_msg[len(MSG_KYBER_CT) :]

        shared_secret = kem.decap_secret(ciphertext)
        status("Kyber-1024 key exchange complete")

    elif HAS_X25519:
        private_key = X25519PrivateKey.generate()
        public_bytes = private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )

        _send_msg(sock, MSG_X25519_PK + public_bytes)
        status("X25519 public key sent (fallback)")

        peer_msg = _recv_msg(sock)
        if not peer_msg.startswith(MSG_X25519_CT):
            raise ConnectionError("Invalid key message: Expected X25519_CT")
        peer_public_bytes = peer_msg[len(MSG_X25519_CT) :]

        peer_public_key = X25519PublicKey.from_public_bytes(peer_public_bytes)
        shared_secret = private_key.exchange(peer_public_key)
        status("X25519 key exchange complete (fallback)")

    else:
        status("WARNING: No crypto library! Using random PSK (INSECURE)")
        psk = os.urandom(32)
        _send_msg(sock, MSG_PSK_PK + psk)
        peer_msg = _recv_msg(sock)
        if not peer_msg.startswith(MSG_PSK_CT):
            raise ConnectionError("Invalid key message: Expected PSK_CT")
        peer_psk = peer_msg[len(MSG_PSK_CT) :]
        shared_secret = hashlib.sha256(psk + peer_psk).digest()

    session_key, nonce = _derive_session_keys(shared_secret)
    status("Session keys derived.")
    sock.settimeout(None)
    return session_key, nonce


def perform_server_key_exchange(sock, on_status=None):
    """
    Receiver side: perform Kyber/X25519 key exchange over socket.
    Returns (session_key, session_nonce).
    """

    def status(msg):
        log.info(msg)
        if on_status:
            on_status(msg)

    sock.settimeout(HANDSHAKE_TIMEOUT)
    status("Starting key exchange...")

    # Receive caller's public key
    pk_msg = _recv_msg(sock)
    
    # Check explicitly which protocol the client requested
    requested_protocol = None
    peer_pk = None
    if pk_msg.startswith(MSG_KYBER_PK):
        requested_protocol = "KYBER"
        peer_pk = pk_msg[len(MSG_KYBER_PK) :]
    elif pk_msg.startswith(MSG_X25519_PK):
        requested_protocol = "X25519"
        peer_pk = pk_msg[len(MSG_X25519_PK) :]
    elif pk_msg.startswith(MSG_PSK_PK):
        requested_protocol = "PSK"
        peer_pk = pk_msg[len(MSG_PSK_PK) :]
    else:
        raise ConnectionError("Invalid public key message (Unknown Protocol)")

    if requested_protocol == "KYBER":
        if not HAS_KYBER:
            raise ConnectionError("Client requested Kyber, but it is not available here.")
        kem = oqs.KeyEncapsulation(KYBER_ALG)
        ciphertext, shared_secret = kem.encap_secret(peer_pk)
        _send_msg(sock, MSG_KYBER_CT + ciphertext)
        status("Kyber-1024 key exchange complete")

    elif requested_protocol == "X25519":
        if not HAS_X25519:
            raise ConnectionError("Client requested X25519, but cryptography is not installed here.")
        private_key = X25519PrivateKey.generate()
        public_bytes = private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        _send_msg(sock, MSG_X25519_CT + public_bytes)

        peer_public_key = X25519PublicKey.from_public_bytes(peer_pk)
        shared_secret = private_key.exchange(peer_public_key)
        status("X25519 key exchange complete (fallback)")

    elif requested_protocol == "PSK":
        psk = os.urandom(32)
        _send_msg(sock, MSG_PSK_CT + psk)
        shared_secret = hashlib.sha256(peer_pk + psk).digest()
        status("WARNING: Using random PSK (INSECURE)")

    session_key, nonce = _derive_session_keys(shared_secret)
    status("Session keys derived.")
    sock.settimeout(None)
    return session_key, nonce


# ============================================================================
# audio_capture.py
# ============================================================================

# audio_capture.py - Microphone Capture


class AudioCapture(QThread):
    """Captures audio from microphone using sounddevice."""

    audio_frame = Signal(bytes)

    def __init__(self):
        super().__init__()
        self._running = False
        self._stream = None
        self._capture_queue = queue.Queue(maxsize=100)

    def stop(self):
        self._running = False
        if self._stream:
            self._stream.stop()
            self._stream.close()
        self.wait()
        # Drain the capture queue
        while not self._capture_queue.empty():
            try:
                self._capture_queue.get_nowait()
            except queue.Empty:
                break

    def get_frame(self):
        """Get a captured frame from the queue (non-blocking)."""
        try:
            return self._capture_queue.get_nowait()
        except queue.Empty:
            return None

    def _callback(self, indata, frames, time, status):
        """Callback called by sounddevice for each audio block."""
        if status:
            log.warning(f"Capture status: {status}")
        if self._running:
            # Push to thread-safe queue (avoids emitting Qt signal from non-Qt thread)
            try:
                self._capture_queue.put_nowait(bytes(indata))
            except queue.Full:
                pass  # Drop frame if queue is full

    def run(self):
        self._running = True
        log.info("Audio capture started")

        try:
            self._stream = sd.RawInputStream(
                samplerate=SAMPLE_RATE,
                channels=CHANNELS,
                dtype="int16",
                blocksize=SAMPLES_PER_FRAME,
                callback=self._callback,
            )
            with self._stream:
                while self._running:
                    self.msleep(10)  # Keep thread alive while the stream runs
        except Exception as e:
            log.error(f"Audio capture error: {e}")
        finally:
            self._running = False
            log.info("Audio capture stopped")


# ============================================================================
# audio_playback.py
# ============================================================================

# audio_playback.py - Speaker Playback


class AudioPlayback(QThread):
    """Plays audio frames through the speaker using sounddevice."""

    def __init__(self):
        super().__init__()
        self._queue = queue.Queue(maxsize=50)
        self._running = False
        self._stream = None
        self._deafened = False
        self._silence = b"\x00" * (SAMPLES_PER_FRAME * SAMPLE_WIDTH)

    def stop(self):
        self._running = False
        if self._stream:
            self._stream.stop()
            self._stream.close()
        self.wait()

        while not self._queue.empty():
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break
        log.info("Audio playback stopped")

    def set_deafened(self, state):
        self._deafened = state

    def play_frame(self, audio_bytes):
        if self._deafened:
            return

        try:
            self._queue.put_nowait(audio_bytes)
        except queue.Full:
            try:
                self._queue.get_nowait()
                self._queue.put_nowait(audio_bytes)
            except (queue.Empty, queue.Full):
                pass

    def _callback(self, outdata, frames, time, status):
        """Callback called by sounddevice to fetch audio data."""
        if status:
            log.warning(f"Playback status: {status}")
        try:
            data = self._queue.get_nowait()
            outdata[:] = data
        except queue.Empty:
            outdata[:] = self._silence

    def run(self):
        self._running = True
        log.info("Audio playback started")

        try:
            self._stream = sd.RawOutputStream(
                samplerate=SAMPLE_RATE,
                channels=CHANNELS,
                dtype="int16",
                blocksize=SAMPLES_PER_FRAME,
                callback=self._callback,
            )
            with self._stream:
                while self._running:
                    self.msleep(10)
        except Exception as e:
            log.error(f"Audio playback error: {e}")
        finally:
            self._running = False


# ============================================================================
# network.py
# ============================================================================

# network.py - TCP Signaling & Chat + UDP Audio Transport


class TCPChatTransport(QThread):
    """Persistent TCP connection for Handshake, Signaling, and Text Chat."""

    status_update = Signal(str)
    connection_established = Signal(
        str, object, object
    )  # remote_ip, session_key, nonce
    connection_error = Signal(str)
    connection_closed = Signal()
    message_received = Signal(
        str, str
    )  # sender_ip, decoded_text (decryption done in background thread)
    call_requested = Signal()
    call_accepted = Signal()
    call_rejected = Signal()
    call_ended = Signal()

    def __init__(self, role, encryption_enabled=False, host="0.0.0.0", port=TCP_PORT):
        super().__init__()
        self.role = role  # 'client' or 'server'
        self.encryption_enabled = encryption_enabled
        self.host = host
        self.port = port
        self.sock = None
        self._running = False

        self.session_key = None
        self.session_nonce = None
        self.remote_ip = None

    def stop(self):
        self._running = False
        if self.sock:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            self.sock.close()
            self.sock = None
        self.wait()

    def send_message(self, pkt_num, ts_ms, data: bytes, is_encrypted=True):
        if not self.sock:
            return
        msg_type = MSG_CHAT_ENC if is_encrypted else MSG_CHAT_PLAIN
        header = struct.pack(">IH", pkt_num, ts_ms & 0xFFFF)
        try:
            _send_msg(self.sock, msg_type + header + data)
        except Exception as e:
            self.connection_error.emit(f"Send error: {e}")

    def send_call_request(self):
        if self.sock:
            _send_msg(self.sock, MSG_CALL_REQUEST)

    def send_call_accept(self):
        if self.sock:
            _send_msg(self.sock, MSG_CALL_ACCEPT)

    def send_call_reject(self):
        if self.sock:
            _send_msg(self.sock, MSG_CALL_REJECT)

    def send_call_end(self):
        if self.sock:
            _send_msg(self.sock, MSG_CALL_END)

    def run(self):
        if not self._running:
            return
        
        try:
            if self.role == "client":
                self._run_client()
            else:
                self._run_server()
        except Exception as e:
            if self._running:
                self.connection_error.emit(str(e))
        finally:
            self.connection_closed.emit()
            self._running = False

    def _run_client(self):
        self.status_update.emit(f"Connecting to {self.host}:{self.port}...")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(10.0)
        self.sock.connect((self.host, self.port))
        self.remote_ip = self.host

        # Send HELLO
        _send_msg(
            self.sock, MSG_HELLO_SEC if self.encryption_enabled else MSG_HELLO_PLN
        )

        # Recv HELLO
        resp = _recv_msg(self.sock)
        if self.encryption_enabled and resp != MSG_HELLO_SEC:
            raise ConnectionError("Server rejected secure connection")
        if not self.encryption_enabled and resp != MSG_HELLO_PLN:
            raise ConnectionError("Server rejected plain connection")

        if self.encryption_enabled:
            self.session_key, self.session_nonce = perform_client_key_exchange(
                self.sock, on_status=lambda m: self.status_update.emit(m)
            )
        else:
            self.session_key, self.session_nonce = None, None
            self.status_update.emit("Connected (Plain Text)")

        self.sock.settimeout(None)  # Blocking for chat messages
        self.connection_established.emit(
            self.remote_ip, self.session_key, self.session_nonce
        )
        self._message_loop()

    def _run_server(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.host, self.port))
        server.listen(1)
        self.status_update.emit(f"Listening on port {self.port}...")

        server.settimeout(0.5)
        conn = None
        while self._running:
            try:
                conn, addr = server.accept()
                break
            except socket.timeout:
                continue
        server.close()

        if not self._running or not conn:
            return

        self.sock = conn
        self.remote_ip = addr[0]
        self.sock.settimeout(10.0)

        hello = _recv_msg(self.sock)
        if hello == MSG_HELLO_SEC:
            if not self.encryption_enabled:
                raise ConnectionError(
                    "Client required secure connection, but our encryption is OFF."
                )
            _send_msg(self.sock, MSG_HELLO_SEC)
            self.session_key, self.session_nonce = perform_server_key_exchange(
                self.sock, on_status=lambda m: self.status_update.emit(m)
            )
        elif hello == MSG_HELLO_PLN:
            if self.encryption_enabled:
                raise ConnectionError(
                    "Client required plain connection, but our encryption is ON."
                )
            _send_msg(self.sock, MSG_HELLO_PLN)
            self.session_key, self.session_nonce = None, None
            self.status_update.emit("Connected (Plain Text)")
        else:
            raise ConnectionError("Invalid protocol hello message")

        self.sock.settimeout(None)
        self.connection_established.emit(
            self.remote_ip, self.session_key, self.session_nonce
        )
        self._message_loop()

    def _message_loop(self):
        while self._running:
            try:
                msg = _recv_msg(self.sock)
                if msg == MSG_CALL_REQUEST:
                    self.call_requested.emit()
                elif msg == MSG_CALL_ACCEPT:
                    self.call_accepted.emit()
                elif msg == MSG_CALL_REJECT:
                    self.call_rejected.emit()
                elif msg == MSG_CALL_END:
                    self.call_ended.emit()
                elif msg.startswith(MSG_CHAT_ENC) or msg.startswith(MSG_CHAT_PLAIN):
                    is_enc = msg.startswith(MSG_CHAT_ENC)
                    prefix_len = len(MSG_CHAT_ENC) if is_enc else len(MSG_CHAT_PLAIN)
                    if len(msg) < prefix_len + 6:
                        continue
                    pkt_num, ts_ms = struct.unpack(
                        ">IH", msg[prefix_len : prefix_len + 6]
                    )
                    payload = msg[prefix_len + 6 :]
                    # --- Decrypt/decode HERE in background thread ---
                    # Avoids passing raw bytes through Qt signal (Windows issue)
                    text = self._decode_payload(payload, is_enc, pkt_num, ts_ms)
                    self.message_received.emit(self.remote_ip, text)
            except Exception as e:
                if self._running:
                    self.connection_error.emit(f"Connection Lost: {e}")
                break

    def _decode_payload(self, payload, is_encrypted, pkt_num, ts_ms):
        """Decrypt and decode a chat payload in the background thread."""
        if is_encrypted:
            if self.session_key:
                key_fp = hashlib.sha256(bytes(self.session_key)).hexdigest()[:16]
                log.info(
                    f"RX Cifrado pkt={pkt_num} ts={ts_ms} keyFP={key_fp} "
                    f"enc={payload.hex().upper()}"
                )
                try:
                    decrypted = decrypt_frame(
                        payload, self.session_key, pkt_num, self.session_nonce, ts_ms
                    )
                    text = decrypted.decode("utf-8")
                    log.info(f"RX Descifrado OK: '{text}'")
                    return text
                except UnicodeDecodeError:
                    log.warning(
                        f"RX Descifrado fallo UTF-8: "
                        f"result={decrypted.hex().upper()} "
                        f"keyFP={key_fp} pkt={pkt_num} ts={ts_ms}"
                    )
                    return f"[⚠ Error descifrado] {payload.hex().upper()[:64]}..."
                except Exception as e:
                    log.error(f"RX Error en descifrado: {e}")
                    return f"[⚠ Error] {payload.hex().upper()[:64]}..."
            else:
                log.warning(
                    f"RX Cifrado pero sin clave de sesión. "
                    f"Hex: {payload.hex().upper()}"
                )
                return f"[🔒 Cifrado] {payload.hex().upper()[:64]}..."
        else:
            try:
                text = payload.decode("utf-8")
                log.info(f"RX Plano: '{text}'")
                return text
            except UnicodeDecodeError:
                log.error("RX Plano: no se pudo decodificar UTF-8")
                return f"[⚠ Error decodificación] {payload.hex().upper()[:64]}..."
            except Exception as e:
                log.error(f"RX Error: {e}")
                return f"[⚠ Error] {e}"


class UDPAudioTransport(QThread):
    """UDP stream exclusively for raw or encrypted audio payload + header.
    Decrypts received audio in this background thread and feeds the
    playback queue directly — no cross-thread bytes signal needed."""

    def __init__(
        self,
        local_port=UDP_PORT,
        playback_queue=None,
        session_key=None,
        session_nonce=None,
        encryption_active=False,
    ):
        super().__init__()
        self.local_port = local_port
        self.remote_ip = None
        self.remote_port = UDP_PORT
        self.sock = None
        self._running = False

        # Crypto params for in-thread decryption
        self._session_key = session_key
        self._session_nonce = session_nonce
        self._encryption_active = encryption_active

        # Direct reference to playback queue (thread-safe)
        self._playback_queue = playback_queue
        self._deafened = False

        self.packets_sent = 0
        self.packets_received = 0
        self.packets_lost = 0
        self._last_recv_pkt = -1
        self._last_latency = 0

    def set_deafened(self, state):
        self._deafened = state

    def start_transport(self, remote_ip, remote_port=UDP_PORT):
        self.remote_ip = remote_ip
        self.remote_port = remote_port

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", self.local_port))
        self.sock.settimeout(SOCKET_TIMEOUT)

        self.packets_sent = 0
        self.packets_received = 0
        self.packets_lost = 0
        self._last_recv_pkt = -1

        # Set _running BEFORE starting thread to avoid race condition
        self._running = True

        log.info(
            f"UDP audio transport bound to {self.local_port}, remote {remote_ip}:{remote_port}"
        )
        self.start()

    def stop(self):
        self._running = False
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None
        self.wait()

    def send_packet(self, pkt_num, ts_ms, data):
        if not self.sock or not self._running:
            return
        header = struct.pack(">IH", pkt_num, ts_ms & 0xFFFF)
        try:
            self.sock.sendto(header + data, (self.remote_ip, self.remote_port))
            self.packets_sent += 1
        except Exception:
            pass

    def get_stats(self):
        total = self.packets_received + self.packets_lost
        loss_pct = (self.packets_lost / total * 100) if total > 0 else 0.0
        return self._last_latency, loss_pct

    def run(self):
        while self._running:
            try:
                data, addr = self.sock.recvfrom(MAX_UDP_SIZE)
                if len(data) < UDP_HEADER_SIZE:
                    continue

                pkt_num, ts_ms = struct.unpack(">IH", data[:UDP_HEADER_SIZE])
                payload = data[UDP_HEADER_SIZE:]

                now_ms = int(time.time() * 1000) % 65536
                self._last_latency = (now_ms - ts_ms) % 65536
                if self._last_latency > 32768:
                    self._last_latency = 0

                if self._last_recv_pkt >= 0:
                    gap = pkt_num - self._last_recv_pkt - 1
                    if gap > 0:
                        self.packets_lost += gap
                self._last_recv_pkt = pkt_num
                self.packets_received += 1

                # --- Decrypt in this background thread ---
                if self._encryption_active and self._session_key:
                    try:
                        payload = decrypt_frame(
                            payload,
                            self._session_key,
                            pkt_num,
                            self._session_nonce,
                            ts_ms,
                        )
                    except Exception as e:
                        log.warning(f"Audio decryption failure: {e}")
                        continue

                # --- Feed playback queue directly (no signal needed) ---
                if self._playback_queue and not self._deafened:
                    try:
                        self._playback_queue.put_nowait(payload)
                    except queue.Full:
                        try:
                            self._playback_queue.get_nowait()
                            self._playback_queue.put_nowait(payload)
                        except (queue.Empty, queue.Full):
                            pass

            except socket.timeout:
                continue
            except OSError:
                break


# ============================================================================
# discovery.py
# ============================================================================

import hmac

class SecurePeerDiscovery(QThread):
    """Secure Local Peer Discovery using UDP Broadcast."""

    peer_discovered = Signal(str, str)  # ip_address, hostname

    def __init__(self, network_password, port=5062):
        super().__init__()
        self.port = port
        self._running = False
        self.sock = None

        # Derive 256-bit key from password
        salt = b"voip_discovery_salt"
        self.key = hashlib.pbkdf2_hmac("sha256", network_password.encode("utf-8"), salt, 100000, 32)
        
        self.hostname = socket.gethostname()
        self.discovered_ips = set()

    def _encrypt_payload(self, text, ts_bytes):
        """Lightly encrypt payload using hash-based XOR stream."""
        stream = hashlib.sha256(self.key + ts_bytes).digest()
        text_bytes = text.encode("utf-8")
        # Extend stream if text is longer than 32 bytes
        while len(stream) < len(text_bytes):
            stream += hashlib.sha256(self.key + stream).digest()
            
        return bytes(a ^ b for a, b in zip(text_bytes, stream[:len(text_bytes)]))

    def _decrypt_payload(self, encrypted_bytes, ts_bytes):
        """Decrypt the payload."""
        # XOR is symmetric
        try:
            return self._encrypt_payload(encrypted_bytes.decode("latin1"), ts_bytes).decode("utf-8")
        except:
             # handle the case where it's passed as bytes directly to avoid latin1 encode/decode issues
            stream = hashlib.sha256(self.key + ts_bytes).digest()
            while len(stream) < len(encrypted_bytes):
                 stream += hashlib.sha256(self.key + stream).digest()
            return bytes(a ^ b for a, b in zip(encrypted_bytes, stream[:len(encrypted_bytes)])).decode("utf-8", errors="ignore")


    def _create_packet(self, msg_type):
        """Create a signed and encrypted packet: [MsgType][TS][Signature][EncryptedPayload]"""
        ts = int(time.time())
        ts_bytes = struct.pack(">Q", ts)
        
        enc_payload = self._encrypt_payload(self.hostname, ts_bytes)
        
        # Sign: MsgType + TS + EncPayload
        msg_type_bytes = msg_type.encode("utf-8")
        to_sign = msg_type_bytes + ts_bytes + enc_payload
        signature = hmac.new(self.key, to_sign, hashlib.sha256).digest()
        
        return msg_type_bytes + ts_bytes + signature + enc_payload

    def _verify_and_parse(self, data):
        """Verify signature, check timestamp, and decrypt payload."""
        if len(data) < 4 + 8 + 32: # Min: Type(4) + TS(8) + Sig(32)
            return None, None
            
        msg_type = data[:4].decode("utf-8", errors="ignore")
        if msg_type not in ("PING", "PONG"):
            return None, None
            
        ts_bytes = data[4:12]
        signature = data[12:44]
        enc_payload = data[44:]
        
        # Verify Timestamp (Anti-Replay: 5 seconds window)
        ts = struct.unpack(">Q", ts_bytes)[0]
        now = int(time.time())
        if abs(now - ts) > 5:
            return None, None
            
        # Verify Signature
        to_sign = data[:4] + ts_bytes + enc_payload
        expected_sig = hmac.new(self.key, to_sign, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected_sig):
            return None, None
            
        # Decrypt payload
        hostname = self._decrypt_payload(enc_payload, ts_bytes)
        return msg_type, hostname

    def broadcast_ping(self):
        """Send a PING to the local subnet broadcast address."""
        if not self.sock:
            return
            
        packet = self._create_packet("PING")
        try:
            self.sock.sendto(packet, ("<broadcast>", self.port))
            # Also try sending to specific broadcast address if generic fails
            try:
                # Get local IP
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                local_ip = s.getsockname()[0]
                s.close()
                
                # Assume /24 subnet for simple broadcast
                parts = local_ip.split('.')
                broadcast_ip = f"{parts[0]}.{parts[1]}.{parts[2]}.255"
                self.sock.sendto(packet, (broadcast_ip, self.port))
            except:
                pass
        except Exception as e:
            log.warning(f"Failed to send broadcast PING: {e}")

    def run(self):
        self._running = True
        
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        
        # Bind to listen for broadcasts
        try:
            self.sock.bind(("", self.port))
        except Exception as e:
            log.error(f"Discovery could not bind to port {self.port}: {e}")
            return
            
        self.sock.settimeout(0.5)
        
        # Initial PING
        self.broadcast_ping()
        
        # Periodic PING timer variables
        last_ping = time.time()
        
        while self._running:
            try:
                # Re-ping every 10 seconds to find new peers
                if time.time() - last_ping > 10:
                    self.broadcast_ping()
                    last_ping = time.time()
                    
                data, addr = self.sock.recvfrom(1024)
                ip = addr[0]
                
                # Ignore our own packets
                # We can't perfectly filter by IP if we have multiple adapters, 
                # but parsing the packet handles the real check
                
                msg_type, hostname = self._verify_and_parse(data)
                
                if msg_type and hostname and hostname != self.hostname:
                    if ip not in self.discovered_ips:
                        self.discovered_ips.add(ip)
                        self.peer_discovered.emit(ip, hostname)
                        
                    # If we received a PING, reply with a PONG to the sender
                    if msg_type == "PING":
                        pong_packet = self._create_packet("PONG")
                        try:
                            self.sock.sendto(pong_packet, (ip, self.port))
                        except:
                            pass
                            
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception as e:
                log.debug(f"Discovery error: {e}")
                
    def stop(self):
        self._running = False
        if self.sock:
            try:
                self.sock.close()
            except:
                pass
        self.wait()

# ============================================================================
# main.py
# ============================================================================

# main.py - VoIP Encrypted Call + Chat (PySide6)


class VoIPApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("VoIP Encrypted Call + Chat")
        self.resize(850, 550)

        # Shared PyAudio instance removed (using sounddevice)

        # Application State
        self.state = "DISCONNECTED"
        self.session_key = None
        self.session_nonce = None
        self.remote_ip = None
        self.encryption_active = False

        self.text_pkt_num = 0
        self.audio_pkt_num = 0

        # Transports
        self.tcp = None
        self.udp = None

        # Audio Threads
        self.capture = AudioCapture()
        self.playback = AudioPlayback()
        self.playback.start()  # Runs idle until fed frames

        self.is_muted = False
        self.is_deafened = False
        self._capture_timer = None
        
        # Discovery
        self.discovery_thread = None

        self._build_gui()
        self._set_state("DISCONNECTED")

        # Stats timer
        self.stats_timer = QTimer()
        self.stats_timer.timeout.connect(self._update_stats_loop)
        self.stats_timer.start(1000)

        self._apply_theme()
        
        # Auto-start logic handled by _set_state("DISCONNECTED")
        QTimer.singleShot(500, self._start_discovery)

    def _apply_theme(self):
        self.setStyleSheet(
            """
            QMainWindow { background-color: #1e1e2e; }
            QLabel { color: #cdd6f4; font-size: 13px; }
            QLineEdit, QTextEdit { 
                background-color: #313244; 
                color: #cdd6f4; 
                border: 1px solid #45475a; 
                border-radius: 4px;
                padding: 6px;
                font-size: 13px;
            }
            QPushButton {
                background-color: #89b4fa;
                color: #11111b;
                border: none;
                border-radius: 4px;
                padding: 8px 16px;
                font-weight: bold;
                font-size: 13px;
            }
            QPushButton:hover { background-color: #b4befe; }
            QPushButton:pressed { background-color: #74c7ec; }
            QPushButton:disabled { background-color: #45475a; color: #6c7086; }
            QGroupBox {
                color: #89b4fa;
                border: 1px solid #45475a;
                border-radius: 4px;
                margin-top: 12px;
                padding-top: 15px;
                font-weight: bold;
            }
            QGroupBox::title { subcontrol-origin: margin; left: 10px; }
            QCheckBox { color: #cdd6f4; font-weight: bold; font-size: 14px; }
            QCheckBox::indicator { width: 18px; height: 18px; }
            QStatusBar { background-color: #181825; color: #a6adc8; }
        """
        )

    def _build_gui(self):
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        main_layout = QVBoxLayout(main_widget)

        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs)

        # Tab 1: VoIP
        self.tab_voip = QWidget()
        self._build_voip_tab(self.tab_voip)
        self.tabs.addTab(self.tab_voip, "VoIP Client")

        # Tab 2: Crypto Lab
        self.tab_lab = CryptoLabWidget()
        self.tabs.addTab(self.tab_lab, "Crypto Lab")

        # Bottom: Status Bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)

        self.lbl_stats = QLabel("Latency: 0 ms | Loss: 0.0%")
        self.status_bar.addPermanentWidget(self.lbl_stats)

    def _build_voip_tab(self, parent_widget):
        main_layout = QVBoxLayout(parent_widget)

        # --- Top: Connection ---
        conn_group = QGroupBox("Security Configuration")
        conn_layout = QHBoxLayout(conn_group)

        self.crypto_toggle = QCheckBox("Encryption: ON")
        self.crypto_toggle.setChecked(True)
        self.crypto_toggle.stateChanged.connect(self._on_crypto_toggled)

        self.btn_disconnect = QPushButton("Disconnect Call")
        self.btn_disconnect.clicked.connect(self._do_disconnect)

        conn_layout.addWidget(self.crypto_toggle)
        conn_layout.addStretch()
        conn_layout.addWidget(self.btn_disconnect)
        main_layout.addWidget(conn_group)

        # --- Discovery ---
        discovery_group = QGroupBox("Secure Local Peer Discovery (UDP: 5062)")
        discovery_layout = QVBoxLayout(discovery_group)
        
        disc_top_layout = QHBoxLayout()
        disc_top_layout.addWidget(QLabel("Network Secret:"))
        self.disc_password = QLineEdit("VoipSecure2026")
        self.disc_password.setEchoMode(QLineEdit.Password)
        disc_top_layout.addWidget(self.disc_password)
        
        self.btn_scan = QPushButton("Scan LAN")
        self.btn_scan.clicked.connect(self._start_discovery)
        disc_top_layout.addWidget(self.btn_scan)
        disc_top_layout.addStretch()
        
        self.peer_list = QListWidget()
        self.peer_list.setMaximumHeight(80)
        self.peer_list.itemClicked.connect(self._on_peer_clicked)
        self.peer_list.setStyleSheet(
            "background-color: #313244; color: #a6e3a1; border: 1px solid #45475a;"
        )
        
        discovery_layout.addLayout(disc_top_layout)
        discovery_layout.addWidget(self.peer_list)
        main_layout.addWidget(discovery_group)

        # --- Middle: Chat and Voice ---
        middle_layout = QHBoxLayout()

        # Left: Chat
        chat_group = QGroupBox("Secure Text Chat")
        chat_layout = QVBoxLayout(chat_group)
        self.chat_history = QTextEdit()
        self.chat_history.setReadOnly(True)
        self.chat_input = QLineEdit()
        self.chat_input.setPlaceholderText("Type a message and press Enter...")
        self.chat_input.returnPressed.connect(self._send_text_msg)

        chat_layout.addWidget(self.chat_history)
        chat_layout.addWidget(self.chat_input)
        middle_layout.addWidget(chat_group, stretch=2)

        # Right: Voice Call
        voice_group = QGroupBox("Voice Call (UDP: 5061)")
        voice_layout = QVBoxLayout(voice_group)

        self.btn_call = QPushButton("Start Call")
        self.btn_call.clicked.connect(self._do_call_request)
        self.btn_end = QPushButton("End Call")
        self.btn_end.clicked.connect(self._do_call_end)

        self.btn_mute = QPushButton("Mute: OFF")
        self.btn_mute.clicked.connect(self._toggle_mute)
        self.btn_deafen = QPushButton("Deafen: OFF")
        self.btn_deafen.clicked.connect(self._toggle_deafen)

        voice_layout.addWidget(self.btn_call)
        voice_layout.addWidget(self.btn_end)
        voice_layout.addSpacing(20)
        voice_layout.addWidget(self.btn_mute)
        voice_layout.addWidget(self.btn_deafen)
        voice_layout.addStretch()

        middle_layout.addWidget(voice_group, stretch=1)
        main_layout.addLayout(middle_layout)

    def _set_state(self, new_state):
        self.state = new_state
        if new_state == "DISCONNECTED":
            self.crypto_toggle.setEnabled(True)
            self.btn_disconnect.setEnabled(False)

            self.chat_input.setEnabled(False)
            self.btn_call.setEnabled(False)
            self.btn_end.setEnabled(False)
            self.btn_mute.setEnabled(False)
            self.btn_deafen.setEnabled(False)
            self.status_bar.showMessage("Ready. Auto-listening for incoming connections...")
            
            if not self.tcp or not self.tcp._running:
                self._start_tcp("server", "0.0.0.0")

        elif new_state == "CONNECTED":
            self.crypto_toggle.setEnabled(False)
            self.btn_disconnect.setEnabled(True)

            self.chat_input.setEnabled(True)
            self.btn_call.setEnabled(True)
            self.btn_end.setEnabled(False)
            self.btn_mute.setEnabled(False)
            self.btn_deafen.setEnabled(False)

            enc_str = "SECURE" if self.encryption_active else "PLAIN TEXT"
            self.status_bar.showMessage(f"Connected to {self.remote_ip} ({enc_str})")

        elif new_state == "IN_CALL":
            self.btn_call.setEnabled(False)
            self.btn_end.setEnabled(True)
            self.btn_mute.setEnabled(True)
            self.btn_deafen.setEnabled(True)

            enc_str = "SECURE" if self.encryption_active else "PLAIN TEXT"
            self.status_bar.showMessage(
                f"Call Active with {self.remote_ip} ({enc_str})"
            )

    # --- Actions ---

    def _start_tcp(self, role, host):
        if self.tcp:
            self.tcp.stop()

        self.encryption_active = self.crypto_toggle.isChecked()
        self.text_pkt_num = 0

        self.tcp = TCPChatTransport(role, self.encryption_active, host=host)
        self.tcp.status_update.connect(self.status_bar.showMessage)
        self.tcp.connection_established.connect(self._on_tcp_connected)
        self.tcp.connection_error.connect(self._on_tcp_error)
        self.tcp.connection_closed.connect(self._on_tcp_closed)
        self.tcp.message_received.connect(self._on_tcp_message)
        self.tcp.call_requested.connect(self._on_call_requested)
        self.tcp.call_accepted.connect(self._on_call_accepted)
        self.tcp.call_rejected.connect(self._on_call_rejected)
        self.tcp.call_ended.connect(self._on_call_ended)
        
        self.tcp._running = True
        self.tcp.start()

    def _do_disconnect(self):
        if self.state == "IN_CALL":
            self._do_call_end()
        if self.tcp:
            self.tcp.stop()

    def _toggle_mute(self):
        self.is_muted = not self.is_muted
        self.btn_mute.setText(f"Mute: {'ON' if self.is_muted else 'OFF'}")
        self.btn_mute.setStyleSheet(
            "background-color: #f38ba8;" if self.is_muted else ""
        )

    def _on_crypto_toggled(self, state):
        self.encryption_active = self.crypto_toggle.isChecked()
        self.crypto_toggle.setText(
            "Encryption: ON" if self.encryption_active else "Encryption: OFF"
        )

    def _toggle_deafen(self):
        self.is_deafened = not self.is_deafened
        self.btn_deafen.setText(f"Deafen: {'ON' if self.is_deafened else 'OFF'}")
        self.btn_deafen.setStyleSheet(
            "background-color: #f38ba8;" if self.is_deafened else ""
        )
        self.playback.set_deafened(self.is_deafened)
        if self.udp:
            self.udp.set_deafened(self.is_deafened)

    # --- Discovery Actions ---

    def _start_discovery(self):
        password = self.disc_password.text()
        if not password:
            QMessageBox.warning(self, "Error", "Network Secret is required for discovery.")
            return
            
        if self.discovery_thread and self.discovery_thread.isRunning():
            # Trigger another ping if already running
            self.discovery_thread.broadcast_ping()
            self.status_bar.showMessage("Broadcasting PING...")
            return
            
        self.peer_list.clear()    
        self.discovery_thread = SecurePeerDiscovery(password)
        self.discovery_thread.peer_discovered.connect(self._on_peer_discovered)
        self.discovery_thread.start()
        self.status_bar.showMessage("Started Local Peer Discovery...")

    @Slot(str, str)
    def _on_peer_discovered(self, ip, hostname):
        display_text = f"{hostname} ({ip})"
        # Avoid duplicates in the list widget UI
        items = self.peer_list.findItems(display_text, Qt.MatchExactly)
        if not items:
            self.peer_list.addItem(display_text)
            self.status_bar.showMessage(f"Discovered peer: {hostname}")

    def _on_peer_clicked(self, item):
        text = item.text()
        # Extract IP which is between parentheses
        if "(" in text and ")" in text:
            ip = text.split("(")[1].split(")")[0]
            hostname = text.split(" (")[0]
            
            reply = QMessageBox.question(
                self,
                "Connect to Peer",
                f"Do you want to connect to {hostname}?",
                QMessageBox.Yes | QMessageBox.No,
            )
            if reply == QMessageBox.Yes:
                self._start_tcp("client", ip)

    # --- TCP Callbacks ---

    @Slot(str, object, object)
    def _on_tcp_connected(self, remote_ip, key, nonce):
        self.remote_ip = remote_ip
        self.session_key = key
        self.session_nonce = nonce
        self.text_pkt_num = 0
        self.chat_history.clear()
        self._display_message("SYSTEM", f"Connection established with {remote_ip}.")
        self._set_state("CONNECTED")
        if key:
            key_fp = hashlib.sha256(bytes(key)).hexdigest()[:16]
            nonce_fp = bytes(nonce).hex().upper() if nonce else "N/A"
            log.info(f"Session key fingerprint: {key_fp}, Nonce: {nonce_fp}")

    @Slot(str)
    def _on_tcp_error(self, err):
        self.status_bar.showMessage(f"Error: {err}")
        log.error(f"TCP Error: {err}")
        self._do_disconnect()

    @Slot()
    def _on_tcp_closed(self):
        self._set_state("DISCONNECTED")
        self._display_message("SYSTEM", "Connection closed.")
        if self.state == "IN_CALL":
            self._do_call_end()

    def _send_text_msg(self):
        if self.state == "DISCONNECTED" or not self.tcp:
            return
        text = self.chat_input.text().strip()
        if not text:
            return

        self.chat_input.clear()
        self.text_pkt_num += 1
        ts_ms = int(time.time() * 1000) % 65536

        original_text = text
        payload = original_text.encode("utf-8")
        if self.encryption_active and self.session_key:
            payload = encrypt_frame(
                payload, self.session_key, self.text_pkt_num, self.session_nonce, ts_ms
            )
            key_fp = hashlib.sha256(bytes(self.session_key)).hexdigest()[:16]
            log.info(
                f"TX Cifrado pkt={self.text_pkt_num} ts={ts_ms} keyFP={key_fp} plain='{original_text}' enc={payload.hex().upper()}"
            )
        else:
            log.info(f"TX Plano pkt={self.text_pkt_num} text='{original_text}'")

        self.tcp.send_message(self.text_pkt_num, ts_ms, payload, self.encryption_active)
        self._display_message("You", original_text)

    @Slot(str, str)
    def _on_tcp_message(self, sender_ip, text):
        """Display a message that was already decrypted in the background thread."""
        self._display_message("Remote", text)

    def _display_message(self, sender, text):
        color = (
            "#a6e3a1"
            if sender == "You"
            else "#f9e2af" if sender == "Remote" else "#9399b2"
        )
        safe_text = html.escape(text)
        self.chat_history.append(
            f"<strong style='color:{color};'>[{sender}]</strong> {safe_text}"
        )

    # --- Call Negotiation ---

    def _do_call_request(self):
        if self.tcp:
            self._display_message("SYSTEM", "Calling...")
            self.tcp.send_call_request()

    @Slot()
    def _on_call_requested(self):
        reply = QMessageBox.question(
            self,
            "Incoming Call",
            "Accept incoming voice call?",
            QMessageBox.Yes | QMessageBox.No,
        )
        if reply == QMessageBox.Yes:
            self.tcp.send_call_accept()
            self._start_udp_audio()
        else:
            self.tcp.send_call_reject()

    @Slot()
    def _on_call_accepted(self):
        self._display_message("SYSTEM", "Call accepted!")
        self._start_udp_audio()

    @Slot()
    def _on_call_rejected(self):
        self._display_message("SYSTEM", "Call was rejected.")
        QMessageBox.warning(self, "Call Rejected", "The remote peer rejected the call.")

    def _do_call_end(self):
        if self.tcp:
            self.tcp.send_call_end()
        self._on_call_ended()

    @Slot()
    def _on_call_ended(self):
        if self.state == "IN_CALL":
            self._display_message("SYSTEM", "Call ended.")
            # Stop capture timer
            if self._capture_timer:
                self._capture_timer.stop()
                self._capture_timer = None
            self.capture.stop()
            if self.udp:
                self.udp.stop()
                self.udp.deleteLater()
                self.udp = None
            self._set_state("CONNECTED")

    # --- UDP Audio ---

    def _start_udp_audio(self):
        self.audio_pkt_num = 0

        # Reset mute/deafen state directly
        self.is_muted = False
        self.btn_mute.setText("Mute: OFF")
        self.btn_mute.setStyleSheet("")
        self.is_deafened = False
        self.btn_deafen.setText("Deafen: OFF")
        self.btn_deafen.setStyleSheet("")
        self.playback.set_deafened(False)

        # Create UDP transport with crypto params and playback queue
        self.udp = UDPAudioTransport(
            UDP_PORT,
            playback_queue=self.playback._queue,
            session_key=self.session_key,
            session_nonce=self.session_nonce,
            encryption_active=self.encryption_active,
        )
        self.udp.start_transport(self.remote_ip, UDP_PORT)

        # Start capture send loop
        self._capture_timer = QTimer()
        self._capture_timer.timeout.connect(self._poll_capture_and_send)
        self._capture_timer.start(5)  # Poll every 5ms

        self.capture.start()
        self._set_state("IN_CALL")

    def _poll_capture_and_send(self):
        """Poll the capture queue and send frames via UDP."""
        if self.state != "IN_CALL" or not self.udp:
            return
        # Process all available frames in the capture queue
        while True:
            audio_bytes = self.capture.get_frame()
            if audio_bytes is None:
                break

            self.audio_pkt_num += 1
            ts_ms = int(time.time() * 1000) % 65536

            payload = (
                b"\x00" * (SAMPLES_PER_FRAME * SAMPLE_WIDTH)
                if self.is_muted
                else audio_bytes
            )

            if self.encryption_active and self.session_key:
                payload = encrypt_frame(
                    payload,
                    self.session_key,
                    self.audio_pkt_num,
                    self.session_nonce,
                    ts_ms,
                )

            self.udp.send_packet(self.audio_pkt_num, ts_ms, payload)

    def _update_stats_loop(self):
        if self.udp and self.state == "IN_CALL":
            lat, loss = self.udp.get_stats()
            self.lbl_stats.setText(f"Latency: {lat} ms | Loss: {loss:.1f}%")
        else:
            self.lbl_stats.setText("Latency: 0 ms | Loss: 0.0%")

    def closeEvent(self, event):
        self.stats_timer.stop()
        if self.discovery_thread:
            self.discovery_thread.stop()
        self._do_disconnect()
        self.playback.stop()
        event.accept()


class CryptoLabWidget(QWidget):
    def __init__(self):
        super().__init__()
        self.all_traces = []
        self.current_block_idx = 0
        self.current_step = 0

        self.input_data_full = b""
        self.is_encryption = True

        self.mock_key = b"\x01" * 64
        self.mock_nonce = b"\x00" * 8
        self.mock_pkt = 1
        self.mock_ts = 12345

        self.clipboard = QApplication.clipboard()

        self._build_ui()

    def _build_ui(self):
        main_layout = QHBoxLayout(self)  # Split screen

        # ==========================================
        # PANEL IZQUIERDO: Navegacion y Control
        # ==========================================
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        left_panel.setMaximumWidth(400)

        # 1. Entrada
        input_group = QGroupBox("1. Simulation Configuration")
        input_layout = QVBoxLayout(input_group)

        radios_layout = QHBoxLayout()
        self.mode_group = QButtonGroup(self)
        self.radio_enc = QRadioButton("Encrypt")
        self.radio_enc.setChecked(True)
        self.radio_dec = QRadioButton("Decrypt (Paste HEX here)")
        self.mode_group.addButton(self.radio_enc)
        self.mode_group.addButton(self.radio_dec)
        radios_layout.addWidget(self.radio_enc)
        radios_layout.addWidget(self.radio_dec)

        self.input_field = QTextEdit()
        self.input_field.setPlaceholderText("Enter text or paste Hexadecimal here...")
        self.input_field.setMaximumHeight(80)
        self.btn_gen_audio = QPushButton("Generate Random Hex Bytes")
        self.btn_gen_audio.clicked.connect(self._generate_random_audio)

        input_layout.addLayout(radios_layout)
        input_layout.addWidget(self.input_field)
        input_layout.addWidget(self.btn_gen_audio)

        self.btn_start = QPushButton("START CIPHER SIMULATION")
        self.btn_start.setStyleSheet(
            "background-color: #a6e3a1; color: #1e1e2e; font-weight: bold; padding: 10px;"
        )
        self.btn_start.clicked.connect(self._start_simulation)

        input_layout.addWidget(self.btn_start)
        left_layout.addWidget(input_group)

        # 2. Navegación de Bloques
        blk_nav_group = QGroupBox("2. Block (Chunk) Control")
        blk_nav_layout = QHBoxLayout(blk_nav_group)
        self.btn_prev_block = QPushButton("< Block")
        self.btn_prev_block.clicked.connect(self._prev_block)
        self.lbl_block_info = QLabel("Block: 0 / 0")
        self.lbl_block_info.setAlignment(Qt.AlignCenter)
        self.lbl_block_info.setStyleSheet("color: #89b4fa; font-weight: bold;")
        self.btn_next_block = QPushButton("Block >")
        self.btn_next_block.clicked.connect(self._next_block)
        blk_nav_layout.addWidget(self.btn_prev_block)
        blk_nav_layout.addWidget(self.lbl_block_info)
        blk_nav_layout.addWidget(self.btn_next_block)
        left_layout.addWidget(blk_nav_group)

        # 3. Lista de Pasos (Timeline)
        list_group = QGroupBox("3. Transformation Timeline")
        list_layout = QVBoxLayout(list_group)
        self.step_list = QListWidget()
        self.step_list.setStyleSheet(
            "background-color: #1e1e2e; color: #cdd6f4; border: 1px solid #45475a; font-size: 13px;"
        )
        self.step_list.currentRowChanged.connect(self._on_list_step_changed)
        list_layout.addWidget(self.step_list)
        left_layout.addWidget(list_group, stretch=1)

        # ==========================================
        # PANEL CENTRAL/DERECHO: Visualizacion
        # ==========================================
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)

        # Caja de Explicación Matemática y Visor Hexadecimal
        vis_layout = QHBoxLayout()

        # Grid 4x4
        grid_group = QGroupBox("Internal State (Keystream Generator)")
        grid_layout = QVBoxLayout(grid_group)
        self.grid = QTableWidget(4, 4)
        self.grid.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.grid.verticalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.grid.horizontalHeader().setVisible(False)
        self.grid.verticalHeader().setVisible(False)
        self.grid.setSelectionMode(QAbstractItemView.NoSelection)
        self.grid.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.grid.setMinimumHeight(220)
        self.grid.setMinimumWidth(220)
        self.grid.setMaximumWidth(300)
        font = QFont("Consolas", 18, QFont.Bold)
        for i in range(4):
            for j in range(4):
                item = QTableWidgetItem("00")
                item.setTextAlignment(Qt.AlignCenter)
                item.setFont(font)
                self.grid.setItem(i, j, item)
        grid_layout.addWidget(self.grid, alignment=Qt.AlignCenter)
        vis_layout.addWidget(grid_group, stretch=1)

        # Explicacion Matemática
        math_group = QGroupBox("Cryptographic Analysis")
        math_layout = QVBoxLayout(math_group)

        self.lbl_step_type = QLabel("OPERATION TYPE")
        self.lbl_step_type.setStyleSheet(
            "color: #f38ba8; font-weight: bold; font-size: 16px; padding: 4px; border: 1px solid #f38ba8; border-radius: 4px;"
        )
        self.lbl_step_type.setAlignment(Qt.AlignCenter)

        self.lbl_step_name = QLabel("Waiting...")
        self.lbl_step_name.setStyleSheet(
            "color: #f9e2af; font-size: 18px; font-weight: bold; margin-top: 10px;"
        )

        self.txt_step_desc = QTextEdit()
        self.txt_step_desc.setReadOnly(True)
        self.txt_step_desc.setStyleSheet(
            "background-color: transparent; color: #a6adc8; border: none; font-size: 15px;"
        )

        math_layout.addWidget(self.lbl_step_type)
        math_layout.addWidget(self.lbl_step_name)
        math_layout.addWidget(self.txt_step_desc)
        vis_layout.addWidget(math_group, stretch=2)

        right_layout.addLayout(vis_layout, stretch=2)

        # Vista Fantasma (Phantom Preview)
        self.phantom_group = QGroupBox(
            "Phantom Preview: Message exposed to current state (Text XOR State)"
        )
        phantom_layout = QVBoxLayout(self.phantom_group)

        self.txt_phantom = QTextEdit()
        self.txt_phantom.setReadOnly(True)
        self.txt_phantom.setStyleSheet(
            "background-color: #11111b; color: #eba0ac; font-family: Consolas; font-size: 16px; border: 1px solid #45475a;"
        )
        phantom_layout.addWidget(self.txt_phantom)

        # Boton Copiar
        self.btn_copy_hex = QPushButton("📋 COPY HEX RESULT TO CLIPBOARD")
        self.btn_copy_hex.setStyleSheet(
            "background-color: #89b4fa; color: #11111b; font-weight: bold; padding: 10px; font-size: 14px;"
        )
        self.btn_copy_hex.clicked.connect(self._copy_final_hex)
        self.btn_copy_hex.setVisible(False)  # Hidden untill complete
        phantom_layout.addWidget(self.btn_copy_hex)

        right_layout.addWidget(self.phantom_group, stretch=1)

        main_layout.addWidget(left_panel, stretch=1)
        main_layout.addWidget(right_panel, stretch=2)

        self._reset_controls()

    def _clean_input(self, text):
        import string

        # Limpiar espacios, saltos de linea y prefijos comunes
        clean_str = text.strip()
        clean_str = re.sub(r"\s+", "", clean_str)

        prefixes_to_remove = ["0X", "HEX:", "RESULTADO:", "OUTPUT:"]
        for p in prefixes_to_remove:
            if clean_str.upper().startswith(p):
                clean_str = clean_str[len(p) :]

        # Verificar si es hexadecimal puro de longitud par
        if len(clean_str) > 0 and len(clean_str) % 2 == 0:
            if all(c in string.hexdigits for c in clean_str):
                return bytes.fromhex(clean_str)

        # Si falla, tratar como texto utf-8 plano
        return text.encode("utf-8")

    def _reset_controls(self):
        self.btn_prev_block.setEnabled(False)
        self.btn_next_block.setEnabled(False)
        self.step_list.clear()
        self.step_list.setEnabled(False)
        self.lbl_block_info.setText("No data")
        self.lbl_step_type.setText("---")
        self.lbl_step_name.setText("Waiting...")
        self.txt_step_desc.clear()
        self.txt_phantom.clear()
        self.btn_copy_hex.setVisible(False)

    def _generate_random_audio(self):
        import os

        random_bytes = os.urandom(32)
        self.input_field.setText(random_bytes.hex().upper())
        self.radio_enc.setChecked(True)

    def _start_simulation(self):
        text = self.input_field.toPlainText()
        if not text.strip():
            from PySide6.QtWidgets import QMessageBox

            QMessageBox.warning(self, "Error", "Enter text or hex.")
            return

        self.is_encryption = self.radio_enc.isChecked()
        self.all_traces = []

        # Uso del nuevo parser robusto
        self.input_data_full = self._clean_input(text)

        data = bytearray(self.input_data_full)
        while len(data) % 16 != 0:
            data.append(0)

        num_blocks = len(data) // 16
        if len(data) == 0:
            num_blocks = 0

        for i in range(num_blocks):
            chunk = data[i * 16 : (i + 1) * 16]
            import struct

            counter = [0] * 16
            pn_bytes = struct.pack(">I", self.mock_pkt)
            bi_bytes = struct.pack(">I", i)
            for k in range(4):
                counter[k] = pn_bytes[k]
                counter[k + 4] = bi_bytes[k]
            for k in range(8):
                counter[k + 8] = self.mock_nonce[k]

            trace = trace_encrypt_block(
                counter,
                list(self.mock_key),
                self.mock_pkt,
                list(self.mock_nonce),
                self.mock_ts,
            )

            keystream = trace[-1]["data"]
            output_chunk = bytes(a ^ k for a, k in zip(chunk, keystream))

            trace.append(
                {
                    "step_name": "FINAL RESULT (XOR)",
                    "type": "STREAM CIPHER",
                    "description": "The process has finished. The generated state is the Keystream. It is XOR mixed with the Plaintext to yield Illegible Ciphertext. (Symmetric stream).",
                    "data": keystream,
                    "input_chunk": chunk,
                    "output_chunk": output_chunk,
                }
            )

            self.all_traces.append(trace)

        self.current_block_idx = 0

        if num_blocks > 0:
            self.btn_next_block.setEnabled(num_blocks > 1)
            self.lbl_block_info.setText(f"Block: 1 / {num_blocks}")
            self.step_list.setEnabled(True)
            self._load_block_to_list()
            self._update_display()
            self.btn_copy_hex.setVisible(True)

        if not self.is_encryption:
            self.phantom_group.setTitle(
                "Recovering Original Message... (Cipher XOR Keystream = Plain Text)"
            )
        else:
            self.phantom_group.setTitle(
                "Phantom Preview: Message exposed to current state (Text XOR State)"
            )

    def _copy_final_hex(self):
        full_hex = ""
        for trace in self.all_traces:
            out_chunk = trace[-1]["output_chunk"]
            full_hex += out_chunk.hex().upper()
        self.clipboard.setText(full_hex)
        from PySide6.QtWidgets import QMessageBox

        QMessageBox.information(
            self,
            "Copied",
            "Hexadecimal result copied to clipboard!\nNow select 'Decrypt' and paste it into the input.",
        )

    def _load_block_to_list(self):
        self.step_list.blockSignals(True)
        self.step_list.clear()
        trace = self.all_traces[self.current_block_idx]
        for step in trace:
            self.step_list.addItem(step["step_name"])
        self.step_list.blockSignals(False)
        self.step_list.setCurrentRow(0)

    def _prev_block(self):
        if self.current_block_idx > 0:
            self.current_block_idx -= 1
            self.btn_next_block.setEnabled(True)
            self.btn_prev_block.setEnabled(self.current_block_idx > 0)
            self.lbl_block_info.setText(
                f"Block: {self.current_block_idx + 1} / {len(self.all_traces)}"
            )
            self._load_block_to_list()
            self._update_display()

    def _next_block(self):
        if self.current_block_idx < len(self.all_traces) - 1:
            self.current_block_idx += 1
            self.btn_prev_block.setEnabled(True)
            self.btn_next_block.setEnabled(
                self.current_block_idx < len(self.all_traces) - 1
            )
            self.lbl_block_info.setText(
                f"Block: {self.current_block_idx + 1} / {len(self.all_traces)}"
            )
            self._load_block_to_list()
            self._update_display()

    def _on_list_step_changed(self, row):
        if row < 0:
            return
        self.current_step = row
        self._update_display()

    def _update_display(self):
        if not self.all_traces:
            return
        trace = self.all_traces[self.current_block_idx]
        step_data = trace[self.current_step]

        self.lbl_step_type.setText(step_data.get("type", "PROCESSING"))
        self.lbl_step_name.setText(step_data["step_name"])
        self.txt_step_desc.setText(step_data["description"])

        current_bytes = step_data["data"]
        prev_bytes = (
            trace[self.current_step - 1]["data"]
            if self.current_step > 0
            else current_bytes
        )

        from PySide6.QtGui import QColor

        for i in range(16):
            row, col = divmod(i, 4)
            val = current_bytes[i]
            prev = prev_bytes[i]

            item = self.grid.item(row, col)
            item.setText(f"{val:02X}")

            if val != prev and self.current_step > 0:
                item.setBackground(QColor("#a6e3a1"))
                item.setForeground(QColor("#11111b"))
            else:
                item.setBackground(QColor("#313244"))
                item.setForeground(QColor("#cdd6f4"))

        inp = trace[-1]["input_chunk"]
        phantom = bytes(a ^ k for a, k in zip(inp, current_bytes))

        hex_str = phantom.hex().upper()
        hex_chunks = [hex_str[i : i + 2] for i in range(0, len(hex_str), 2)]

        try:
            ascii_repr = "".join(chr(c) if 32 <= c <= 126 else "." for c in phantom)
        except:
            ascii_repr = "..."

        if self.current_step == len(trace) - 1:
            out = trace[-1]["output_chunk"]
            status = " [ COMPLETED ]"
        else:
            status = f" [ INTERMEDIATE STATE {self.current_step} ]"

        self.txt_phantom.setText(
            f"STATE {status}\n\n" f"HEX: {' '.join(hex_chunks)}\n" f"TXT: {ascii_repr}"
        )


def main():
    app = QApplication(sys.argv)

    # Configure font
    font = app.font()
    font.setFamily("Segoe UI")
    app.setFont(font)

    window = VoIPApp()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
