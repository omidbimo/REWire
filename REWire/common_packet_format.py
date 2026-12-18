from socket import inet_ntoa
import logging
log = logging.getLogger(__name__)

from .rw_packet import Field, Packet, _reject_trailing_bytes, _split_prefix
from .rw_enum import REnum
from .cip_types import *


class CPFId(REnum):
    NULL_ADDRESS                = 0x0000
    CIP_IDENTITY                = 0x000C
    CIP_SECURITY_INFORMATION    = 0x0086
    ETHERNETIP_CAPABILITY       = 0x0087
    ETHERNETIP_USAGE            = 0x0088
    CONNECTED_ADDRESS           = 0x00A1
    CONNECTED_DATA              = 0x00B1
    UNCONNECTED_DATA            = 0x00B2
    LIST_SERVICES               = 0x0100
    SOCKADDR_INFO_O2T           = 0x8000
    SOCKADDR_INFO_T2O           = 0x8001
    SEQUENCED_ADDRESS           = 0x8002
    DTLS_UNCONNECTED_MESSAGE    = 0x8003


class SinZero(BYTES):
    wire_size = 8


class Revision(BYTES):
    wire_size = 2


class _CPFItemHeader(Packet):
    _fields = (
        Field("type_id", UINT, default=0),
        Field("length", UINT, default=0),
    )


class CPFItem(Packet):
    def __init_subclass__(cls):
        super().__init_subclass__()
        # Reuse the flat schema so callers keep their existing item attributes.
        cls._payload_type = type(
            f"_{cls.__name__}Payload",
            (Packet,),
            {"__module__": cls.__module__, "_fields": cls._fields[2:]},
        )

    def pack(self):
        payload_type = self._payload_type
        payload = payload_type(*(getattr(self, field.name) for field in payload_type._fields))
        payload_data = payload.pack()
        header = _CPFItemHeader(self.type_id, len(payload_data))
        self.length = header.length
        return header.pack() + payload_data

    @classmethod
    def unpack_prefix(cls, bstream, *, length=None):
        header, remaining = _CPFItemHeader.unpack_prefix(bstream)
        item_type = _ITEM_TYPES.get(header.type_id)
        if item_type is None:
            raise ValueError(f"Unknown CPF item: 0x{header.type_id:04X}")
        if not issubclass(item_type, cls):
            raise ValueError(f"{cls.__name__}: unexpected CPF type 0x{header.type_id:04X}")
        item_length = _CPFItemHeader.wire_size + header.length
        if length is not None and length != item_length:
            raise ValueError(f"{cls.__name__}: expected length {item_length}, got {length}")
        payload_type = item_type._payload_type
        payload, remaining = payload_type.unpack_prefix(remaining, length=header.length)
        values = {field.name: getattr(payload, field.name) for field in payload_type._fields}
        return item_type(type_id=header.type_id, length=header.length, **values), remaining

    @classmethod
    def dissect(cls, bstream):
        return cls.unpack_prefix(bstream)


class CPF(ARRAY):
    def __init__(self, items=None):
        super().__init__(dtype=CPFItem, items=items)

    def pack(self):
        return UINT(self.item_count).pack() + super().pack()

    @classmethod
    def unpack(cls, bstream):
        value, remaining = cls.unpack_prefix(bstream)
        _reject_trailing_bytes(remaining, cls)
        return value

    @classmethod
    def unpack_prefix(cls, bstream, *, length=None):
        data, remaining = _split_prefix(bstream, length)
        item_count, data = UINT.unpack_prefix(data)
        items = []
        for _ in range(item_count):
            item, data = CPFItem.unpack_prefix(data)
            items.append(item)
        if length is None:
            return cls(items), data
        _reject_trailing_bytes(data, cls)
        return cls(items), remaining

    @classmethod
    def dissect(cls, bstream):
        return cls.unpack_prefix(bstream)

    def get_item(self, item_id):
        return next((item for item in self if item.type_id == item_id), None)


class NullAddressItem(CPFItem):
    _fields = (
        Field("type_id", UINT, default=CPFId.NULL_ADDRESS),
        Field("length", UINT, default=0),
        )


class ConnectedAddressItem(CPFItem):
    _fields = (
        Field("type_id", UINT, default=CPFId.CONNECTED_ADDRESS),
        Field("length", UINT, default=4),
        Field("connection_identifier", UDINT, default=0),
        )


class SequencedAddressItem(CPFItem):
    _fields = (
        Field("type_id", UINT, default=CPFId.SEQUENCED_ADDRESS),
        Field("length", UINT, default=8),
        Field("connection_identifier", UDINT, default=0),
        Field("encapsulation_sequence_number", UDINT, default=0),
        )


class UnconnectedDataItem(CPFItem):
    _fields = (
        Field("type_id", UINT, default=CPFId.UNCONNECTED_DATA),
        Field("length", UINT, default=0),
        Field("data", BYTES, default=b""),
        )

class ConnectedDataItem(CPFItem):
    _fields = (
        Field("type_id", UINT, default=CPFId.CONNECTED_DATA),
        Field("length", UINT, default=0),
        Field("data", BYTES, default=b""),
        )

class ListServicesItem(CPFItem):
    _fields = (
        Field("type_id", UINT, default=CPFId.LIST_SERVICES),
        Field("length", UINT, default=0),
        Field("protocol_version", UINT, default=0),
        Field("capability_flags", UINT, default=0),
        Field("service_name", STRING, default=b""),
        )

    def __str__(self):
        msg = "Capability Flags: 0x{:04X}\n".format(self.capability_flags)
        if self.capability_flags == 0:
            msg += "".ljust(4, ' ') + "-\n"
        if self.capability_flags & (1 << 5):
            msg += "".ljust(4, ' ') + "- Supports EtherNet/IP encapsulation of CIP\n"
        if self.capability_flags & (1 << 8):
            msg += "".ljust(4, ' ') + "- Supports CIP transport class 0 or 1 UDP-based connections\n"
        if self.capability_flags & ~((1 << 5) | (1 << 8)):
            msg += "".ljust(4, ' ') + "- Unknown capability Flags are set\n"
        msg += "Name of Service: {}".format(self.service_name)
        return msg


class SockaddrInfoItem(CPFItem):
    _fields = (
        Field("type_id", UINT, default=0),
        Field("length", UINT, default=0),
        Field("sin_family", INT, default=0),
        Field("sin_port", UINT, default=0),
        Field("sin_addr", UDINT, default=0),
        Field("sin_zero", SinZero, default=0),
        )

class CIPIdentityItem(CPFItem):
    _fields = (
        Field("type_id", UINT, default=CPFId.CIP_IDENTITY),
        Field("length", UINT, default=0),
        Field("encapsulation_protocol_version", UINT, default=0),
        Field("sin_family", INT, default=0),
        Field("sin_port", UINT, default=0),
        Field("sin_addr", UDINT, default=0),
        Field("sin_zero", SinZero, default=0),
        Field("vendor_id", UINT, default=0),
        Field("device_type", UINT, default=0),
        Field("product_code", UINT, default=0),
        Field("revision", Revision, default=0),
        Field("status", WORD, default=0),
        Field("serial_number", UDINT, default=0),
        Field("product_name", SHORT_STRING, default=""),
        Field("state", USINT, default=0),
        )

    def __str__(self):
        return (
            "EncapProtocolVersion: {}\n".format(self.encapsulation_protocol_version) +
            "sin_family:           {}\n".format(self.sin_family) +
            "sin_port:             {}(0x{:X})\n".format(self.sin_port, self.sin_port) +
            "sin_addr:             {}\n".format(inet_ntoa(self.sin_addr.pack())) +
            "sin_Zero:             {}\n".format(":".join("{:02X}".format(octet) for octet in self.sin_zero)) +
            "vendor_id:            {}(0x{:X})\n".format(self.vendor_id, self.vendor_id) +
            "device_type:          {}(0x{:X})\n".format(self.device_type, self.device_type) +
            "product_code:         {}(0x{:X})\n".format(self.product_code, self.product_code) +
            "revision:             {}.{}\n".format(self.revision[0], self.revision[1]) +
            "status:               {}(0x{:X})\n".format(self.status, self.status) +
            "serial_number:        {}\n".format(self.serial_number) +
            "product_name:         {}\n".format(self.product_name) +
            "state:                {}(0x{:X})".format(self.state, self.state)
            )


class CIPSecurityItem(CPFItem):
    _fields = (
        Field("type_id", UINT, default=CPFId.CIP_SECURITY_INFORMATION),
        Field("length", UINT, default=0),
        Field("security_profiles", WORD, default=0),
        Field("cip_security_state", USINT, default=0),
        Field("ethernetip_security_state", USINT, default=0),
        Field("iana_port_state", BYTE, default=0),
        Field("security_profile_configured", WORD, default=0),
        )

    def __str__(self):
        msg = "::ListIdentity Extension 0x01 <CIP security information>\n"
        cip_security_state_msg = [
                                "Factory Default Configuration",
                                "Configuration In Progress",
                                "Configured",
                                "Incomplete Configuration",
                                ]

        eip_security_state_msg = [
                                "Factory Default Configuration",
                                "Configuration In Progress",
                                "Configured",
                                "Pull Model In Progress",
                                "Pull Model Completed",
                                "Pull Model Disabled",
                                ]

        msg += f"  Security Profiles: 0x{self.security_profiles:04X}\n"

        if self.security_profiles & (1 << 0):
            msg += "    - EtherNet/IP Integrity Profile(Obsoleted)\n"
        if self.security_profiles & (1 << 1):
            msg += "    - EtherNet/IP Confidentiality Profile\n"
        if self.security_profiles & (1 << 2):
            msg += "    - CIP Authorization Profile(Reserved)\n"
        if self.security_profiles & (1 << 3):
            msg += "    - CIP User Authentication Profile\n"

        if self.cip_security_state < len(cip_security_state_msg):
            msg += f"  CIP Security State: {self.cip_security_state} "
            msg += f"({cip_security_state_msg[self.cip_security_state]})\n"
        else:
            msg += f"  CIP Security State: {self.cip_security_state}\n"

        if self.ethernetip_security_state < len(eip_security_state_msg):
            msg += f"  EtherNet/IP Security State: {self.ethernetip_security_state} "
            msg += f"({eip_security_state_msg[self.ethernetip_security_state]})\n"
        else:
            msg += f"  EtherNet/IP Security State: {self.ethernetip_security_state}\n"

        msg += "  IANA Port State: 0x{self.iana_port_state:02X}\n"
        if self.iana_port_state & (1 << 0):
            msg += "    - 44818/tcp   Open\n"
        if self.iana_port_state & (1 << 1):
            msg += "    - 44818/udp   Open\n"
        if self.iana_port_state & (1 << 2):
            msg += "    - 2222/udp    Open\n"
        if self.iana_port_state & (1 << 3):
            msg += "    - 2221/tcp    Open\n"
        if self.iana_port_state & (1 << 4):
            msg += "    - 2221/udp    Open\n"

        if self.security_profile_configured == 0x00:
            msg += "  Security Profiles Configured: 0x{:04X}(None)".format(
                self.security_profile_configured)
        else:
            msg += "  Security Profiles Configured: 0x{:04X}".format(
                self.security_profile_configured)
        if self.security_profile_configured & (1 << 0):
            msg += "    - EtherNet/IP Integrity Profile(Obsoleted)"
        if self.security_profile_configured & (1 << 1):
            msg += "    - EtherNet/IP Confidentiality Profile"
        if self.security_profile_configured & (1 << 2):
            msg += "    - CIP Authorization Profile(Reserved)"
        if self.security_profile_configured & (1 << 3):
            msg += "    - CIP User Authentication Profile"
        return msg


class EtherNetIPCapabilityItem(CPFItem):
    _fields = (
        Field("type_id", UINT, default=CPFId.ETHERNETIP_CAPABILITY),
        Field("length", UINT, default=0),
        Field("transport_application_profile", DWORD, default=0),
        )

    def __str__(self):
        msg = "::ListIdentity Extension 0x02 <EtherNet/IP Transports>\n"
        msg += f"  EtherNet/IP Capability: 0x{self.transport_application_profile:08X}\n"
        if self.transport_application_profile & (1 << 0):
            msg += "    - bit0: UCMM over TCP\n"
        if self.transport_application_profile & (1 << 1):
            msg += "    - bit1: UCMM over UDP\n"
        if self.transport_application_profile & (1 << 2):
            msg += "    - bit2: Class3 connections via TCP\n"
        if self.transport_application_profile & (1 << 3):
            msg += "    - bit3: Class3 connections via UDP\n"
        if self.transport_application_profile & (1 << 4):
            msg += "    - bit4: Class2 connections via TCP\n"
        if self.transport_application_profile & (1 << 5):
            msg += "    - bit5: Class2 connections via UDP\n"
        if self.transport_application_profile & (1 << 6):
            msg += "    - bit6: Class1 connections\n"
        if self.transport_application_profile & (1 << 7):
            msg += "    - bit7: Class0 connections"
        return msg


class EtherNetIPUsageItem(CPFItem):
    _fields = (
        Field("type_id", UINT, default=CPFId.ETHERNETIP_USAGE),
        Field("length", UINT, default=0),
        Field("usage_application_profile", DWORD, default=0),
        )

    def __str__(self):
        msg = "::ListIdentity Extension 0x03 <EtherNet/IP Usage>\n"
        msg += f"  EtherNet/IP Usage: 0x{self.usage_application_profile:08X}\n"
        if self.usage_application_profile & (1 << 0):
            msg += "    - bit0: Standard EtherNet/IP usage profile\n"
        if self.usage_application_profile & (1 << 1):
            msg += "    - bit1: In-Cabinet EtherNet/IP usage profile"
        return msg


class DTLSUnconnectedMessageItem(CPFItem):
    _fields = (
        Field("type_id", UINT, default=CPFId.DTLS_UNCONNECTED_MESSAGE),
        Field("length", UINT, default=10),
        Field("unconn_msg_type", UINT, default=1),
        Field("transaction_number", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("unconnected_message", BYTES, default=b""),
        )


_ITEM_TYPES = {
    CPFId.NULL_ADDRESS: NullAddressItem,
    CPFId.CIP_IDENTITY: CIPIdentityItem,
    CPFId.CIP_SECURITY_INFORMATION: CIPSecurityItem,
    CPFId.ETHERNETIP_CAPABILITY: EtherNetIPCapabilityItem,
    CPFId.ETHERNETIP_USAGE: EtherNetIPUsageItem,
    CPFId.CONNECTED_ADDRESS: ConnectedAddressItem,
    CPFId.CONNECTED_DATA: ConnectedDataItem,
    CPFId.UNCONNECTED_DATA: UnconnectedDataItem,
    CPFId.LIST_SERVICES: ListServicesItem,
    CPFId.SOCKADDR_INFO_O2T: SockaddrInfoItem,
    CPFId.SOCKADDR_INFO_T2O: SockaddrInfoItem,
    CPFId.SEQUENCED_ADDRESS: SequencedAddressItem,
    CPFId.DTLS_UNCONNECTED_MESSAGE: DTLSUnconnectedMessageItem,
}
