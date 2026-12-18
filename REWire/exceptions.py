from .common import CIPGeneralStatus
from .rw_enum import REnum
from .rw_packet import _reject_trailing_bytes
from .cip_types import *

class EncapsulationStatus(REnum):
    SUCCESS                      = 0x00
    INVALID_COMMAND              = 0x01
    INSUFFICIENT_MEMORY          = 0x02
    MALFORMED_MESSAGE            = 0x03
    INVALID_SESSION_HANDLE       = 0x64
    INVALID_LENGTH               = 0x65
    UNSUPPORTED_PROTOCOL_VERSION = 0x69
    SERVICE_NOT_ALLOWED_FOR_PORT = 0x6A

class ExtendedStatus(ARRAY):

    def __init__(self, items=()):
        super().__init__(UINT, items)

    def pack(self):
        return USINT(self.item_count).pack() + super().pack()

    @classmethod
    def unpack(cls, bstream):
        status, remaining = cls.unpack_prefix(bstream)
        _reject_trailing_bytes(remaining, cls)
        return status

    @classmethod
    def unpack_prefix(cls, bstream, *, length=None):
        count, remaining = USINT.unpack_prefix(bstream)
        size = USINT.wire_size + count * UINT.wire_size
        if length is not None and length != size:
            raise ValueError(f"{cls.__name__}: expected length {size}, got {length}")
        return super().unpack_prefix(remaining, dtype=UINT, count=count)

    @classmethod
    def dissect(cls, bstream):
        return cls.unpack_prefix(bstream)

    def __str__(self):
        return "["+",".join("0x{:02X}".format(err) for err in self)+"]"

class EncapsulationError(Exception):
    def __init__(self, status):
        self.status = status
        super().__init__(
            "Encapsulation request received an unexpected Status: 0x{:08X}({})".format(
            status, EncapsulationStatus.name(status)))

class CIPError(Exception):
    def __init__(self, GSC, ESC=[]):
        self.GeneralStatus = GSC
        self.ExtendedStatus = ESC
        super().__init__('CIP response status: 0x{:02X}({})-{}'.format(GSC, CIPGeneralStatus(GSC).name, ESC))