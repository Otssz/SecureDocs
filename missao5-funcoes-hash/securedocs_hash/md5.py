from __future__ import annotations

import math

from ._base import MASK32, MerkleDamgard, rotl32

K = [int(abs(math.sin(i + 1)) * 2 ** 32) & MASK32 for i in range(64)]

S = ([7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 +
     [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4)


class MD5(MerkleDamgard):
    name = "md5"
    digest_size = 16
    block_size = 64
    length_bytes = 8
    byteorder = "little"
    word_bytes = 4
    _IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)

    def _compress(self, block: bytes) -> None:
        M = [int.from_bytes(block[4 * i:4 * i + 4], "little") for i in range(16)]
        a, b, c, d = self._h

        for i in range(64):
            if i < 16:
                f = (b & c) | (~b & d)
                g = i
            elif i < 32:
                f = (d & b) | (~d & c)
                g = (5 * i + 1) % 16
            elif i < 48:
                f = b ^ c ^ d
                g = (3 * i + 5) % 16
            else:
                f = c ^ (b | (~d & MASK32))
                g = (7 * i) % 16

            f = (f + a + K[i] + M[g]) & MASK32
            a, d, c = d, c, b
            b = (b + rotl32(f, S[i])) & MASK32

        self._h = [(x + y) & MASK32 for x, y in zip(self._h, (a, b, c, d))]


def md5(data: bytes = b"") -> MD5:
    return MD5(data)
