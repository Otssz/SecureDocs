from __future__ import annotations

from ._base import MASK32, MerkleDamgard, rotl32


class SHA1(MerkleDamgard):
    name = "sha1"
    digest_size = 20
    block_size = 64
    length_bytes = 8
    byteorder = "big"
    word_bytes = 4
    _IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)

    def _compress(self, block: bytes) -> None:
        W = [int.from_bytes(block[4 * i:4 * i + 4], "big") for i in range(16)]
        for t in range(16, 80):
            W.append(rotl32(W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16], 1))

        a, b, c, d, e = self._h

        for t in range(80):
            if t < 20:
                f, k = (b & c) | (~b & d), 0x5A827999
            elif t < 40:
                f, k = b ^ c ^ d, 0x6ED9EBA1
            elif t < 60:
                f, k = (b & c) | (b & d) | (c & d), 0x8F1BBCDC
            else:
                f, k = b ^ c ^ d, 0xCA62C1D6

            temp = (rotl32(a, 5) + (f & MASK32) + e + k + W[t]) & MASK32
            e, d, c, b, a = d, c, rotl32(b, 30), a, temp

        self._h = [(x + y) & MASK32 for x, y in zip(self._h, (a, b, c, d, e))]


def sha1(data: bytes = b"") -> SHA1:
    return SHA1(data)
