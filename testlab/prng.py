"""Seeded non-cryptographic PRNG and deterministic payload generators for CyroWall TestLab.

Intentionally uses Python's standard Mersenne Twister (`random.Random`) with explicit
seeds and zero cryptographic or encryption libraries.
"""

from __future__ import annotations

import gzip
import io
import math
import random
import zipfile
from collections import Counter
from typing import Final

# Natural high-entropy file magic prefixes that CyroWall treats as benign compressed/media.
# High-entropy suspicious PRNG payloads avoid colliding with these headers deterministically.
_KNOWN_MAGIC_PREFIXES: Final[tuple[bytes, ...]] = (
    b"PK\x03\x04",  # ZIP
    b"PK\x05\x06",  # ZIP empty
    b"\x1f\x8b",  # GZIP
    b"\x28\xb5\x2f\xfd",  # ZSTD
    b"\xfd7zXZ\x00",  # XZ
    b"7z\xbc\xaf\x27\x1c",  # 7Z
    b"BZh",  # BZIP2
    b"\x89PNG\r\n\x1a\n",  # PNG
    b"\xff\xd8\xff",  # JPEG
    b"%PDF-",  # PDF
    b"GIF87a",  # GIF
    b"GIF89a",  # GIF
    b"RIFF",  # WAV/AVI/WEBP
    b"OggS",  # OGG
    b"fLaC",  # FLAC
    b"\x1a\x45\xdf\xa3",  # MKV/WEBM
    b"age-encryption.org/",  # Age
    b"-----BEGIN PGP",  # PGP
)

_BENIGN_WORDS: Final[tuple[str, ...]] = (
    "alpha",
    "bravo",
    "charlie",
    "delta",
    "echo",
    "foxtrot",
    "module",
    "record",
    "status",
    "metric",
    "report",
    "sample",
    "widget",
    "parser",
    "buffer",
    "window",
    "signal",
    "fixture",
    "benign",
    "testing",
    "project",
    "summary",
    "archive",
    "channel",
)

# Deterministic fixed timestamp for reproducible ZIP archives.
_FIXED_ZIP_DATE_TIME: Final[tuple[int, int, int, int, int, int]] = (2026, 1, 1, 0, 0, 0)


def shannon_entropy_mbit(data: bytes) -> int:
    """Compute Shannon entropy in millibits per byte (0..=8000), matching CyroWall's scale."""
    if not data:
        return 0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    mbit = int(round(entropy * 1000.0))
    return max(0, min(8000, mbit))


def _starts_with_known_magic(data: bytes) -> bool:
    return any(data.startswith(prefix) for prefix in _KNOWN_MAGIC_PREFIXES)


class DeterministicPrng:
    """Seeded PRNG producing reproducible benign, archive, canary, and high-entropy bytes."""

    def __init__(self, seed: int) -> None:
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise TypeError(f"seed must be an integer, got {type(seed).__name__}")
        self._seed = seed
        self._rng = random.Random(seed)

    @property
    def seed(self) -> int:
        return self._seed

    def high_entropy_bytes(self, size: int) -> bytes:
        """Generate deterministic high-entropy PRNG bytes without known media/archive magic."""
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError(f"size must be a non-negative integer, got {size!r}")
        if size == 0:
            return b""

        buf = bytearray(self._rng.randbytes(size))
        # Deterministically avoid accidental magic-header collisions on the leading bytes.
        attempts = 0
        while _starts_with_known_magic(bytes(buf[:24])) and attempts < 16:
            head_len = min(24, size)
            buf[:head_len] = self._rng.randbytes(head_len)
            attempts += 1
        return bytes(buf)

    def benign_text_bytes(self, size: int, *, label: str = "doc") -> bytes:
        """Generate low-entropy deterministic structured plain-text fixture content."""
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError(f"size must be a non-negative integer, got {size!r}")
        if size == 0:
            return b""

        lines: list[str] = [f"# cyrowall-testlab benign fixture ({label})\n"]
        line_idx = 0
        total = len(lines[0].encode("ascii"))
        while total < size:
            w1 = _BENIGN_WORDS[self._rng.randrange(len(_BENIGN_WORDS))]
            w2 = _BENIGN_WORDS[self._rng.randrange(len(_BENIGN_WORDS))]
            val = self._rng.randrange(1000, 9999)
            line = f"row={line_idx:04d} key={w1}_{w2} value={val} status=ok\n"
            lines.append(line)
            total += len(line)
            line_idx += 1

        raw = "".join(lines).encode("ascii")
        return raw[:size]

    def benign_csv_bytes(self, size: int, *, label: str = "table") -> bytes:
        """Generate low-entropy deterministic CSV fixture content."""
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError(f"size must be a non-negative integer, got {size!r}")
        if size == 0:
            return b""

        header = f"id,label,category,metric\n"
        lines: list[str] = [header]
        total = len(header)
        row_idx = 0
        while total < size:
            cat = _BENIGN_WORDS[self._rng.randrange(len(_BENIGN_WORDS))]
            metric = self._rng.randrange(10, 999)
            line = f"{row_idx:04d},{label},{cat},{metric}\n"
            lines.append(line)
            total += len(line)
            row_idx += 1

        return "".join(lines).encode("ascii")[:size]

    def canary_fixture_bytes(self, size: int, *, index: int = 0) -> bytes:
        """Generate harmless, PII-free TestLab canary fixture text."""
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError(f"size must be a non-negative integer, got {size!r}")
        if size == 0:
            return b""

        header = (
            f"# cyrowall-testlab synthetic canary fixture #{index:02d}\n"
            "# harmless test fixture - no PII - simulator owned\n"
        )
        body = self.benign_text_bytes(max(0, size - len(header)), label=f"canary_{index:02d}")
        return (header.encode("ascii") + body)[:size]

    def archive_source_bytes(self, size: int) -> bytes:
        """Generate structured benign source bytes that compress into high-entropy archives."""
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError(f"size must be a non-negative integer, got {size!r}")
        if size == 0:
            return b""

        # Mix varied base-36 tokens and numeric fields so DEFLATE output is genuinely
        # high-entropy (~7.6-7.9 bits/byte) while the uncompressed input remains plain ASCII.
        alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        chunks: list[str] = ["# cyrowall-testlab archive source payload\n"]
        total = len(chunks[0])
        seq = 0
        while total < size:
            tok = "".join(alphabet[self._rng.randrange(len(alphabet))] for _ in range(18))
            num = self._rng.randrange(100000, 999999)
            line = f"{seq:05d}:{tok}:{num}\n"
            chunks.append(line)
            total += len(line)
            seq += 1
        return "".join(chunks).encode("ascii")[:size]

    @staticmethod
    def build_deterministic_gzip(payload: bytes, *, compresslevel: int = 6) -> bytes:
        """Build a bit-for-bit reproducible gzip archive with valid magic header (0x1f 0x8b)."""
        return gzip.compress(payload, compresslevel=compresslevel, mtime=0)

    @staticmethod
    def build_deterministic_zip(
        members: dict[str, bytes],
        *,
        compresslevel: int = 6,
    ) -> bytes:
        """Build a bit-for-bit reproducible ZIP archive with valid magic header (PK\\x03\\x04)."""
        buf = io.BytesIO()
        with zipfile.ZipFile(
            buf,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=compresslevel,
        ) as zf:
            for name in sorted(members.keys()):
                info = zipfile.ZipInfo(filename=name, date_time=_FIXED_ZIP_DATE_TIME)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o600 << 16
                zf.writestr(info, members[name])
        return buf.getvalue()
