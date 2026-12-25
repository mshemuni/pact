"""What a policy sets in the registry (``Registry.pol``, MS-GPREG 2.2.1): whether PCs request certificates by themselves,
and the CAs that they are to trust."""

import contextlib
import struct
from collections.abc import Iterator
from dataclasses import dataclass

from cryptography import x509

from pardus_connector.certificates import load_certificate
from pardus_connector.group_policy import utils


@dataclass(frozen=True)
class RegistrySettings:
    """The part of a policy's registry settings that is of use here."""

    enrollment: bool | None = None  # whether PCs request certificates by themselves; None if it says nothing about it
    roots: tuple[x509.Certificate, ...] = ()


def read_registry(data: bytes) -> RegistrySettings:
    """Raises ``ValueError`` for a damaged file."""
    enrollment, roots = None, []
    for key, value, kind, content in _entries(data):
        key, value = key.lower(), value.lower()
        if key == utils.ENROLLMENT_KEY and value == utils.ENROLLMENT_VALUE and kind == utils.DWORD and len(content) == 4:
            flags = int.from_bytes(content, "little")
            enrollment = bool(flags & utils.ENROLLMENT_ENABLED) and not flags & utils.ENROLLMENT_DISABLED
        elif key.startswith(utils.ROOTS_KEY) and value == utils.ROOTS_VALUE:
            certificate = _certificate(content)
            if certificate is not None:
                roots.append(certificate)
    return RegistrySettings(enrollment, tuple(roots))


def _entries(data: bytes) -> Iterator[tuple[str, str, int, bytes]]:
    """``[key;value;type;size;data]``, in UTF-16, one after the other."""
    if not data.startswith(utils.REGISTRY_HEADER):
        raise ValueError("it isn't a policy's file for the registry")
    offset = len(utils.REGISTRY_HEADER)

    def expect(sign: str) -> None:
        nonlocal offset
        if data[offset : offset + 2] != sign.encode("utf-16-le"):
            raise ValueError(f"damaged at byte {offset}")
        offset += 2

    def text() -> str:
        nonlocal offset
        end = offset
        while data[end : end + 2] != b"\0\0":
            if end + 2 > len(data):
                raise ValueError(f"damaged at byte {offset}")
            end += 2
        found, offset = data[offset:end].decode("utf-16-le", errors="replace"), end + 2
        return found

    def number() -> int:
        nonlocal offset
        if offset + 4 > len(data):
            raise ValueError(f"damaged at byte {offset}")
        offset += 4
        return int.from_bytes(data[offset - 4 : offset], "little")

    while offset < len(data):
        expect("[")
        key = text()
        expect(";")
        value = text()
        expect(";")
        kind = number()
        expect(";")
        size = number()
        expect(";")
        if offset + size > len(data):
            raise ValueError(f"damaged at byte {offset}")
        content = data[offset : offset + size]
        offset += size
        expect("]")
        yield key, value, kind, content


def _certificate(blob: bytes) -> x509.Certificate | None:
    """The certificate among its properties, as Windows stores both: a number, 1, the size and the content of each."""
    offset = 0
    with contextlib.suppress(struct.error):
        while offset < len(blob):
            number, _, size = struct.unpack_from("<III", blob, offset)
            offset += 12
            if number == utils.CERTIFICATE_PROPERTY:
                return load_certificate(blob[offset : offset + size])
            offset += size
    return None
