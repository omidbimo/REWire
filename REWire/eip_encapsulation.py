from dataclasses import dataclass
from time import time, sleep, asctime, monotonic
from typing import Literal, Tuple, Annotated
import random
import logging

from .rw_enum import REnum
from .rw_packet import Field, Packet
from .cip_types import *
from .rw_socket import RWSocket, RW_TCPSocket, RW_TLSSocket, TCP, UDP
from .exceptions import EncapsulationStatus, EncapsulationError
from .rw_watchdog import WatchdogTimer
from .common_packet_format import (
    CPF,
    CPFId,
    CPFItem,
    CIPIdentityItem,
    ListServicesItem,
    CIPSecurityItem,
    EtherNetIPCapabilityItem,
    EtherNetIPUsageItem,
    ConnectedAddressItem,
    ConnectedDataItem,
    NullAddressItem,
    UnconnectedDataItem,
    )

logger = logging.getLogger(__name__)

class EncapsulationCommands(REnum):
    NOP                 = 0x00
    LIST_SERVICES       = 0x04
    LIST_IDENTITY       = 0x63
    LIST_INTERFACES     = 0x64
    REGISTER_SESSION    = 0x65
    UNREGISTER_SESSION  = 0x66
    SEND_RR_DATA        = 0x6F
    SEND_UNIT_DATA      = 0x70
    START_DTLS          = 0xC8


class SenderContext(BYTES):
    wire_size = 8


class EncapsulationHeader(Packet):
    _fields = (
        Field("command", UINT, default=0),
        Field("length", UINT, default=0),
        Field("session_handle", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("sender_context", SenderContext, default=0),
        Field("options", UDINT, default=0),
    )


class EncapsulationPacket(Packet):
    _fields = (
        Field("encap_header", EncapsulationHeader, default=EncapsulationHeader()),
        Field("encap_data", BYTES, default=b""),
    )

    def pack(self):
        payload = BYTES(self.encap_data).pack()
        header = self.encap_header
        header.length = UINT(len(payload))
        return header.pack() + payload

    @classmethod
    def unpack_prefix(cls, bstream, *, length=None):
        header, remaining = EncapsulationHeader.unpack_prefix(bstream)
        size = EncapsulationHeader.wire_size + header.length
        if length is not None and length != size:
            raise ValueError(f"{cls.__name__}: expected length {size}, got {length}")
        payload, remaining = BYTES.unpack_prefix(remaining, length=header.length)
        return cls(header, payload), remaining


class NOP(Packet):
    _fields = (
        Field("command", UINT, default=EncapsulationCommands.NOP),
        Field("length", UINT, default=0),
        Field("session_handle", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("sender_context", SenderContext, default=0),
        Field("options", UDINT, default=0),
        )


class ListServicesRequest(Packet):
    _fields = (
        Field("command", UINT, default=EncapsulationCommands.LIST_SERVICES),
        Field("length", UINT, default=0),
        Field("session_handle", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("sender_context", SenderContext, default=0),
        Field("options", UDINT, default=0),
        )


class ListServicesResponse(Packet):
    _fields = (
        Field("command", UINT, default=0),
        Field("length", UINT, default=0),
        Field("session_handle", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("sender_context", SenderContext, default=0),
        Field("options", UDINT, default=0),
        Field("encap_data", BYTES, default=b""),
        )


class ListIdentityRequest(Packet):
    _fields = (
        Field("command", UINT, default=EncapsulationCommands.LIST_IDENTITY),
        Field("length", UINT, default=0),
        Field("session_handle", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("sender_context", SenderContext, default=500),
        Field("options", UDINT, default=0),
        )

class ListIdentityResponse(Packet):
    _fields = (
        Field("command", UINT, default=0),
        Field("length", UINT, default=0),
        Field("session_handle", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("sender_context", SenderContext, default=0),
        Field("options", UDINT, default=0),
        Field("encap_data", BYTES, default=b""),
        )


class ListInterfacesRequest(Packet):
    _fields = (
        Field("command", UINT, default=EncapsulationCommands.LIST_INTERFACES),
        Field("length", UINT, default=0),
        Field("session_handle", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("sender_context", SenderContext, default=0),
        Field("options", UDINT, default=0),
        )


class ListInterfacesResponse(Packet):
    _fields = (
        Field("command", UINT, default=0),
        Field("length", UINT, default=0),
        Field("session_handle", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("sender_context", SenderContext, default=0),
        Field("options", UDINT, default=0),
        Field("encap_data", BYTES, default=b""),
        )


class RegisterSessionRequest(Packet):
    _fields = (
        Field("command", UINT, default=EncapsulationCommands.REGISTER_SESSION),
        Field("length", UINT, default=4),
        Field("session_handle", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("sender_context", SenderContext, default=0),
        Field("options", UDINT, default=0),
        Field("protocol_version", UINT, default=1),
        Field("option_flags", UINT, default=0),
        )

class RegisterSessionResponse(Packet):
    _fields = (
        Field("command", UINT, default=0),
        Field("length", UINT, default=0),
        Field("session_handle", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("sender_context", SenderContext, default=0),
        Field("options", UDINT, default=0),
        Field("protocol_version", UINT, default=0),
        Field("option_flags", UINT, default=0),
        )


class UnregisterSessionRequest(Packet):
    _fields = (
        Field("command", UINT, default=EncapsulationCommands.UNREGISTER_SESSION),
        Field("length", UINT, default=0),
        Field("session_handle", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("sender_context", SenderContext, default=0),
        Field("options", UDINT, default=0),
        )

class SendRRData(Packet):
    _fields = (
        Field("command", UINT, default=EncapsulationCommands.SEND_RR_DATA),
        Field("length", UINT, default=6),
        Field("session_handle", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("sender_context", SenderContext, default=0),
        Field("options", UDINT, default=0),
        Field("interface_handle", UDINT, default=0), # Shall be zero when encapsulating CIP
        Field("timeout", UINT, default=0),
        Field("encapsulated_packet", BYTES, default=b""),
        )


class SendUnitData(Packet):
    _fields = (
        Field("command", UINT, default=EncapsulationCommands.SEND_UNIT_DATA),
        Field("length", UINT, default=16),
        Field("session_handle", UDINT, default=0),
        Field("status", UDINT, default=0),
        Field("sender_context", SenderContext, default=0),
        Field("options", UDINT, default=0),
        Field("interface_handle", UDINT, default=0),
        Field("timeout", UINT, default=0),
        Field("encapsulated_packet", BYTES, default=b""),
        )


class EncapSession():
    def __init__(self, socket_: RWSocket, timeout: float=120.0):
        self.handle = None
        self.seq_number = 0 # handle << 32
        self._owners = [] # Connections using this session
        self.inactivity_timeout = timeout
        self.watchdog = None

        if not isinstance(socket_, RW_TCPSocket) and not isinstance(socket_, RW_TLSSocket):
            raise Exception(f"Invalid socket of type {type(socket_)}! A socket of type TCP or TLS is required.")

        self.socket = socket_

    @classmethod
    def from_addr(cls, host_ip: str, server_ip: str, **kwargs):
        timeout = 120.0
        if kwargs:
            timeout = kwargs.get("timeout", 120.0)
        return cls(TCP(host_ip, server_ip), timeout)

    def open(self):
        if self.peer_ip is None:
            self.socket.connect()

        if self.handle is None:
            self.handle = register_session(self.socket)
            self.seq_number = self.handle << 32
            self.watchdog = WatchdogTimer(timeout=self.inactivity_timeout, on_timeout=self.handle_timeout)
            self.socket._sessions.append(self)

    def close(self):
        if self.handle is not None:
            if not self._owners:
                try:
                    unregister_session(self.socket, self.handle)
                except:
                    pass
                self.watchdog.stop()
                self.socket._sessions.remove(self)

                if not self.socket._sessions:
                    self.socket.close()

                self.handle = None
                self.watchdog = None
                self.seq_number = 0

    def __del__(self):
        self.close()

    @property
    def host_port(self):
        try:
            return self.socket.host_port
        except:
            return None

    @property
    def host_ip(self):
        try:
            return self.socket.host_ip
        except:
            return None

    @property
    def peer_ip(self):
        try:
            return self.socket.peer_ip
        except:
            return None

    @property
    def peer_port(self):
        return self.socket.peer_port

    @property
    def peer_certs(self):
        return self.socket.peer_certs

    def __repr__(self):
        return f"{self.__class__.__name__}(handle=0x{self.handle:X}, sequence_number=0x{self.seq_number:X})"

    def add_owner(self, owner):
        self._owners.append(owner)

    def remove_owner(self, owner):
        try:
            self._owners.remove(owner)
        except:
            pass

    def handle_timeout(self):
        logger.error(f"Inactivity Timeout! Session 0x{self.handle:X} closed.")
        self.close()

    """
    EncapsulationTransport contains all services required to transport
    EtherNet/IP messages.
    The following is a list of services required by the Full EtherNet/IP
    Transport profile.

    ID        Command                 Transport Protocol    session
    -----------------------------------------------------------------
    0x0000    NOP                     TCP[TLS]                 -
    0x0004    ListServices            TCP[TLS]/UDP             -
    0x0063    ListIdentity            TCP[TLS]/UDP             -
    0x0064    ListInterfaces          TCP[TLS]/UDP             -
    0x0065    RegisterSession         TCP[TLS]                 -
    0x0066    UnRegisterSession       TCP[TLS]                 -
    0x006F    SendRRData              TCP[TLS]              required
    0x0070    SendUnitData            TCP[TLS]              required
    """

def _receive_frames(socket_: RWSocket, timeout):
    """Yield complete encapsulation frames, retaining unread stream bytes."""
    if not isinstance(socket_, RW_TCPSocket):
        yield from socket_.receive(timeout)
        return

    deadline = monotonic() + timeout
    pending, peer, timestamp = getattr(socket_, "_encapsulation_pending", (bytearray(), None, None))
    header_size = EncapsulationHeader.wire_size
    first_read = True
    while True:
        while len(pending) >= header_size:
            header = EncapsulationHeader.unpack(pending[:header_size])
            frame_size = header_size + header.length
            if len(pending) < frame_size:
                break
            frame = bytes(pending[:frame_size])
            del pending[:frame_size]
            yield frame, peer, timestamp

        remaining = deadline - monotonic()
        if remaining <= 0 and not first_read:
            return
        first_read = False
        chunks = socket_.receive(max(0, remaining))
        if not chunks:
            return
        for data, peer, timestamp in chunks:
            pending.extend(data)
        socket_._encapsulation_pending = pending, peer, timestamp


def reset_encapsulation_inactivity(socket_: RWSocket):
    # Reset the encapsulation session inactivity timeout

    try:
        for session in socket_._sessions:
            session.watchdog.reset()
    except:
        pass

def nop(socket_: RWSocket) -> None:
    """
    Send the encapsulation command 0x0000 (NOP) to a remote device
    """
    reset_encapsulation_inactivity(socket_)
    req = NOP().pack()
    socket_.send(req)


def _discovery_replies(rsp_data, command, time_ref):
    for data, sender_address, timestamp in rsp_data:
        header, _ = EncapsulationHeader.unpack_prefix(data)
        if header.command != command:
            logger.warning("Expected discovery command 0x%04X, got 0x%04X", command, header.command)
            continue
        if header.status != 0:
            raise EncapsulationError(header.status)
        reply = EncapsulationPacket.unpack(data)
        yield reply.encap_data, sender_address, timestamp - time_ref


@dataclass(frozen=True)
class ListServicesResult:
    sender_address: tuple[str, int]
    delay_seconds: float
    services: tuple[ListServicesItem, ...]


def list_services_unpack_response(rsp_data, time_ref) -> list[ListServicesResult]:
    results = []
    for payload, address, delay in _discovery_replies(
        rsp_data, EncapsulationCommands.LIST_SERVICES, time_ref
    ):
        services = tuple(item for item in CPF.unpack(payload) if isinstance(item, ListServicesItem))
        results.append(ListServicesResult(address, delay, services))
    return results


def list_services(socket_: RWSocket) -> list[ListServicesResult]:
    reset_encapsulation_inactivity(socket_)
    req = ListServicesRequest(sender_context=SenderContext(500)).pack()

    socket_.send(req)
    t_send = time()
    network_rsp = _receive_frames(socket_, 1.0)

    return list_services_unpack_response(network_rsp, time_ref=t_send)


@dataclass(frozen=True)
class ListIdentityResult:
    """One adapter reply to a ListIdentity request.

    delay_seconds is the reply's local receive timestamp minus the time
    recorded immediately after sending the request. It includes adapter
    reply delays and depends on local receive timestamping.
    """

    sender_address: tuple[str, int]
    delay_seconds: float
    identity: CIPIdentityItem
    cpf_items: tuple[CPFItem, ...]

    @property
    def security(self) -> CIPSecurityItem | None:
        return next((item for item in self.cpf_items if isinstance(item, CIPSecurityItem)), None)


    @property
    def capability(self) -> EtherNetIPCapabilityItem | None:
        return next((item for item in self.cpf_items if isinstance(item, EtherNetIPCapabilityItem)), None)

    @property
    def usage(self) -> EtherNetIPUsageItem | None:
        return next((item for item in self.cpf_items if isinstance(item, EtherNetIPUsageItem)), None)


def list_identity_unpack_response(rsp_data, time_ref) -> list[ListIdentityResult]:
    """Decode discovery replies and measure their delay from the send time."""
    discovered = []
    for data, sender_addr, timestamp in rsp_data:

        header, _ = EncapsulationHeader.unpack_prefix(data)

        if header.command != EncapsulationCommands.LIST_IDENTITY:
            logger.warning("Unexpected response to List Identity request!" +
                " expected:0x{:02X}, got:0x{:02X}".format(
                    EncapsulationCommands.LIST_IDENTITY, header.command))

            continue

        if header.status != 0:
            raise EncapsulationError(header.status)

        encap_rsp = ListIdentityResponse.unpack(data)

        logger.debug("Received ListIdentity from {} with {:04.3f} sec delay.".format(
            sender_addr, timestamp - time_ref))

        # There might be several encap_data from multiple devices.
        # Each Encapsulated data also possibly consists of multiple CPF items.
        cpf = CPF.unpack(encap_rsp.encap_data)

        identity_items = []
        for item in cpf:
            if (item.type_id == CPFId.CIP_IDENTITY or
                item.type_id == CPFId.CIP_SECURITY_INFORMATION or
                item.type_id == CPFId.ETHERNETIP_CAPABILITY or
                item.type_id == CPFId.ETHERNETIP_USAGE):

                identity_items.append(item)
                continue

            # Unexpected CPF item! Ignore the item.
            logger.error("Invalid item in CPF packet!" +
                "0x{:02X}".format(item.type_id))

        identity = next((item for item in identity_items if isinstance(item, CIPIdentityItem)), None)
        if identity is None:
            logger.warning("Ignoring ListIdentity reply from %s without an identity item", sender_addr)
            continue
        discovered.append(ListIdentityResult(
            sender_addr, timestamp - time_ref, identity, tuple(identity_items)
        ))
    return discovered


def list_identity(socket_: RWSocket, max_delay_ms=500) -> list[ListIdentityResult]:
    """
    Performs a send/receive cycle for the encapsulation command: 0x0063 (ListIdentity)
    over UDP and supports both unicast and broadcast

    param: str host_ip: IPv4 of the local host in dotted-decimal format
    param: str server_ip: IPv4 of the remote server in dotted-decimal format
    param: broadcast: If True, the UDP packet will be sent as a Broadcast packet.
           In this case, the server_ip will be used as the broadcast IP
    param: max_delay_ms: Only for broadcast requests, determines the maximum
           acceptable response delay. Note that this value may be adjusted by
           the scanner to match the requirements.

    Returns one ListIdentityResult per reply containing an identity item.
    """
    reset_encapsulation_inactivity(socket_)

    # Adjusting the delay value with respect to the CIP spec.
    try:
        if socket_.is_broadcast:
            if max_delay_ms == 0:
                max_delay_ms = 2000
            elif max_delay_ms < 500:
                max_delay_ms = 500
    except:
        pass

    req = ListIdentityRequest(sender_context=max_delay_ms).pack()

    socket_.send(req)
    t_send = time()
    network_rsp = _receive_frames(socket_, float(max_delay_ms)/1000)
    return list_identity_unpack_response(network_rsp, t_send)


@dataclass(frozen=True)
class ListInterfaceItem:
    type_id: int
    data: bytes


@dataclass(frozen=True)
class ListInterfacesResult:
    sender_address: tuple[str, int]
    delay_seconds: float
    interfaces: tuple[ListInterfaceItem, ...]


def list_interfaces(socket_: RWSocket) -> list[ListInterfacesResult]:
    reset_encapsulation_inactivity(socket_)
    socket_.send(ListInterfacesRequest(sender_context=SenderContext(500)).pack())
    t_send = time()
    results = []
    for payload, address, delay in _discovery_replies(
        _receive_frames(socket_, 1.0), EncapsulationCommands.LIST_INTERFACES, t_send
    ):
        count, data = UINT.unpack_prefix(payload)
        interfaces = []
        for _ in range(count):
            type_id, data = UINT.unpack_prefix(data)
            size, data = UINT.unpack_prefix(data)
            item_data, data = BYTES.unpack_prefix(data, length=size)
            interfaces.append(ListInterfaceItem(type_id, bytes(item_data)))
        if data:
            raise ValueError(f"ListInterfaces response has {len(data)} trailing bytes")
        results.append(ListInterfacesResult(address, delay, tuple(interfaces)))
    return results


def register_session_unpack_response(rsp_data, req_sender_context):
    for data, _, timestamp in rsp_data:

        header, _ = EncapsulationHeader.unpack_prefix(data)

        if header.command != EncapsulationCommands.REGISTER_SESSION:
            logger.warning("Unexpected command in response to RegisterSession request! " +
                " expected:0x{:02X}, got:0x{:02X}".format(
                EncapsulationCommands.REGISTER_SESSION, header.command))
            continue

        encap_rsp = RegisterSessionResponse.unpack(data)

        if encap_rsp.status != EncapsulationStatus.SUCCESS:
            raise EncapsulationError(encap_rsp.status)

        if encap_rsp.sender_context != req_sender_context:
            logger.warning("Unexpected sender context in response to RegisterSession request! " +
                " expected:0x{:08X}, got:0x{:08X}".format(
                req_sender_context, encap_rsp.sender_context))
            continue

        if encap_rsp.protocol_version != 1 and encap_rsp.option_flags != 0:
            raise Exception("Unexpected register session response data! " +
                "protocol version={}, option flags={}".format(
                    encap_rsp.protocol_version, encap_rsp.option_flags))
        return encap_rsp.session_handle

    raise Exception(
        "Failed to register session! No proper response from the remote server!")


def register_session(socket_: RWSocket):
    reset_encapsulation_inactivity(socket_)
    req = RegisterSessionRequest(sender_context=random.randint(0, 0xFFFFFFFFFFFFFFFF))

    socket_.send(req.pack())
    network_rsp = _receive_frames(socket_, 1.0)
    session_handle = register_session_unpack_response(network_rsp, req.sender_context)
    logger.info(f"Session 0x{session_handle:08X} opened.")
    return session_handle


def unregister_session(socket_, session_handle):
    req = UnregisterSessionRequest(session_handle=session_handle)
    socket_.send(req.pack())
    logger.info(f"Session 0x{session_handle:08X} closed.")


def send_rr_data(socket_: RWSocket, session_handle, sender_context, payload, timeout=0):
    """
    Sends the encapsulation command 0x006F(SendRRData) to a remote device
    - Only TCP-based transport is supported

    param: sock : REW_SocketWrapper
    param: session_handle
    param: payload
    param: timeout  note: When encpsulating CIP, the timeout shall be zero
    param: sender_context

    return: -
    """
    reset_encapsulation_inactivity(socket_)
    req = SendRRData(session_handle=session_handle,
                     sender_context=SenderContext(sender_context),
                     timeout=timeout,
                     encapsulated_packet=payload,
                     length=UINT(len(payload))+6,
                     )

    socket_.send(req.pack())

def rcv_rr_data(socket_: RWSocket, sender_context, timeout=5000):
    network_rsp = _receive_frames(socket_, float(timeout)/1000)

    for data, _, timestamp in network_rsp:

        header, _ = EncapsulationHeader.unpack_prefix(data)

        if header.command != EncapsulationCommands.SEND_RR_DATA:
            logger.warning("Unexpected response to SendRRData request!" +
                " expected:0x{:02X}, got:0x{:02X}".format(EncapsulationCommands.SEND_RR_DATA, header.command))
            continue

        encap_rsp = SendRRData.unpack(data)

        if encap_rsp.status != EncapsulationStatus.SUCCESS:
            raise EncapsulationError(encap_rsp.status)

        if encap_rsp.sender_context != SenderContext(sender_context):
            raise Exception("Unexpected encap sender_context in SendRRData response! " +
                            f"expected:{sender_context}, got={encap_rsp.sender_context}")

        if encap_rsp.interface_handle != 0:
            logger.error("Unexpected interface handle in response to SendRRData request!" +
                f" expected:0x{encap_rsp.interface_handle:08X}, got:0x{0:08X}")

        reset_encapsulation_inactivity(socket_)
        return (encap_rsp.encapsulated_packet, timestamp)

    raise Exception(
        "SendRRData failed! No proper response from the remote server within {:.3f} seconds!".format(timeout))


def send_unit_data(socket_: RWSocket, session_handle, sender_context, payload, timeout=0):
    reset_encapsulation_inactivity(socket_)
    req = SendUnitData( session_handle=session_handle,
                        sender_context=SenderContext(sender_context),
                        timeout=UINT(timeout),
                        encapsulated_packet=payload,
                        length=UINT(len(payload))+6,
                        )

    socket_.send(req.pack())

def rcv_unit_data(socket_, sender_context, timeout=5000):
    network_rsp = _receive_frames(socket_, float(timeout)/1000)

    for data, _, timestamp in network_rsp:

        header, _ = EncapsulationHeader.unpack_prefix(data)

        if header.command != EncapsulationCommands.SEND_UNIT_DATA:
            logger.warning("Unexpected response to SendUnitData request!" +
                " expected:0x{:02X}, got:0x{:02X}".format(EncapsulationCommands.SEND_UNIT_DATA, header.command))
            continue

        encap_rsp = SendUnitData.unpack(data)

        if encap_rsp.status != EncapsulationStatus.SUCCESS:
            raise EncapsulationError(encap_rsp.status)

        if encap_rsp.interface_handle != 0:
            logger.error("Unexpected interface handle in response to SendUnitData request!" +
                         f" expected:0x{encap_rsp.interface_handle:08X}, got:0x{0:08X}")

        reset_encapsulation_inactivity(socket_)
        return (encap_rsp.encapsulated_packet, timestamp)

    raise Exception(f"SendUnitData failed! Received no response from the remote server: {socket_.peer_ip}")
