from __future__ import annotations

import copy as _copy

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF


def rotl32(x: int, n: int) -> int:
    x &= MASK32
    return ((x << n) | (x >> (32 - n))) & MASK32


def rotr32(x: int, n: int) -> int:
    x &= MASK32
    return ((x >> n) | (x << (32 - n))) & MASK32


def rotr64(x: int, n: int) -> int:
    x &= MASK64
    return ((x >> n) | (x << (64 - n))) & MASK64


def rotl64(x: int, n: int) -> int:
    x &= MASK64
    n %= 64
    return ((x << n) | (x >> (64 - n))) & MASK64


def _to_bytes(data) -> bytes:
    if isinstance(data, str):
        raise TypeError("Strings devem ser codificadas antes do hash (ex.: texto.encode('utf-8'))")
    return bytes(data)


class HashBase:
    name: str = "base"
    digest_size: int = 0
    block_size: int = 0

    def update(self, data) -> "HashBase":
        raise NotImplementedError

    def digest(self) -> bytes:
        raise NotImplementedError

    def hexdigest(self) -> str:
        return self.digest().hex()

    def copy(self) -> "HashBase":
        return _copy.deepcopy(self)

    def __repr__(self) -> str:
        return f"<{self.name} objeto hash>"


class MerkleDamgard(HashBase):
    _IV: tuple = ()
    length_bytes: int = 8
    byteorder: str = "big"
    word_bytes: int = 4

    def __init__(self, data: bytes = b"", *, _state=None, _length: int = 0):
        self._h = list(_state) if _state is not None else list(self._IV)
        self._buffer = b""
        self._length = _length
        if data:
            self.update(data)

    def update(self, data) -> "MerkleDamgard":
        data = _to_bytes(data)
        self._length += len(data)
        buf = self._buffer + data
        bs = self.block_size
        n_full = len(buf) // bs
        for i in range(n_full):
            self._compress(buf[i * bs:(i + 1) * bs])
        self._buffer = buf[n_full * bs:]
        return self

    def digest(self) -> bytes:
        clone = self.copy()
        clone._finalize()
        out = b"".join(w.to_bytes(self.word_bytes, self.byteorder) for w in clone._h)
        return out[: self.digest_size]

    @classmethod
    def padding(cls, message_length: int) -> bytes:
        bs, lb = cls.block_size, cls.length_bytes
        pad = b"\x80"
        pad += b"\x00" * ((bs - lb - (message_length + 1) % bs) % bs)
        pad += ((message_length * 8) % (1 << (8 * lb))).to_bytes(lb, cls.byteorder)
        return pad

    def _finalize(self) -> None:
        tail = self._buffer + self.padding(self._length)
        bs = self.block_size
        for i in range(0, len(tail), bs):
            self._compress(tail[i:i + bs])
        self._buffer = b""

    def _compress(self, block: bytes) -> None:
        raise NotImplementedError

    @classmethod
    def state_from_digest(cls, digest: bytes) -> list:
        wb = cls.word_bytes
        return [int.from_bytes(digest[i:i + wb], cls.byteorder) for i in range(0, len(digest), wb)]
