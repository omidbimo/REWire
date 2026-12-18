import logging
logger = logging.getLogger(__name__)

from ..exceptions import CIPError
from ..rw_packet import Field, Packet
from ..cip_types import *
from ..common     import *
from ..explicit_transport import (
        MessageRouterRequest,
        MessageRouterResponse,
        )

from .cip_object import *


class Object0x0002_Services(CIPServiceId):
    SYMBOLIC_TRANSLATION =  0x4B
    SEND_RECEIVE_FRAGMENT = 0x4C


class FragmentationFlags(REnum):
    FIRST = 0x01
    LAST  = 0x02
    ABORT = 0x04


class SendReceiveFragmentPacket(Packet):
    _fields = (
        Field("fragmentation_version", USINT, default=1),
        Field("fragmentation_flags", BYTE, default=FragmentationFlags.FIRST),
        Field("reserved", Padding2, default=0),
        Field("info", UDINT, default=0),
        Field("embedded_data", BYTES, default=b""),
        )

class ObjectList(Packet):
    _fields = (
        Field("number", UINT, default=0),
        Field("classes", ARRAY, default=ARRAY(dtype=UINT)),
    )

    def __init__(self, number=0, classes=()):
        if not isinstance(classes, ARRAY) or classes.dtype is not UINT:
            classes = ARRAY(dtype=UINT, items=[UINT(item) for item in classes])
        super().__init__(number, classes)

    def pack(self):
        items = self.classes
        if not isinstance(items, ARRAY) or items.dtype is not UINT:
            items = ARRAY(dtype=UINT, items=[UINT(item) for item in items])
        count = UINT(items.item_count)
        data = items.pack()
        self.number = count
        return count.pack() + data

    @classmethod
    def unpack_prefix(cls, bstream, *, length=None):
        count, remaining = UINT.unpack_prefix(bstream)
        size = UINT.wire_size * (1 + count)
        if length is not None and length != size:
            raise ValueError(f"{cls.__name__}: expected length {size}, got {length}")

        items = ARRAY(dtype=UINT)
        for _ in range(count):
            item, remaining = UINT.unpack_prefix(remaining)
            items.append(item)
        return cls(count, items), remaining


class Object0x0002(CIPObjectCommon):
    class_id = 0x02
    revision = 1
    class_name = "Message Router Object"
    services = Object0x0002_Services

    _class_attributes = CIPClassAttributes

    _instance_attributes = (
        Attribute(1,  "object_list",         ObjectList),
        Attribute(2,  "number_available",    UINT),
        Attribute(3,  "number_active",       UINT),
        Attribute(4,  "active_connections",  ARRAY),
        )

    def send_receive_fragment(self, embedded_service_id, embedded_class_id,
            embedded_instance_id, embedded_attribute_id=None, embedded_data=b'', rsp_dt=None):

        embed_req = MessageRouterRequest(service=embedded_service_id)
        embed_req.request_path += RequestPath(embedded_class_id, embedded_instance_id, embedded_attribute_id)
        embed_req.request_data = embedded_data
        embed_req = embed_req.pack()
        # 2 bytes: sequence_count
        # 1 byte: service_id
        # 1 byte: path_size
        # 4 bytes: request_path (MR request)
        # 1 byte: fragmentation_version
        # 1 byte: fragmentation_flags
        # 2 bytes: reserved
        # 4 bytes: info
        max_fragment_size = self.client.o2t_size - 16
        if max_fragment_size <= 0:
            raise ValueError("Connection size leaves no room for request fragments")

        for offset in range(0, len(embed_req), max_fragment_size):
            fragment = embed_req[offset:offset + max_fragment_size]
            flags = 0
            info = offset
            if offset == 0:
                flags |= FragmentationFlags.FIRST
                info = len(embed_req)
            if offset + len(fragment) == len(embed_req):
                flags |= FragmentationFlags.LAST
            network_rsp = self.send_receive_fragment_step(1, flags, info, fragment)

        response_data = bytearray()
        expected_size = None
        while True:
            reply = SendReceiveFragmentPacket.unpack(network_rsp)
            flags = reply.fragmentation_flags
            if flags & FragmentationFlags.ABORT:
                raise ValueError("Adapter aborted the fragmented response")
            if expected_size is None:
                if not flags & FragmentationFlags.FIRST:
                    raise ValueError("Fragmented response is missing its FIRST fragment")
                expected_size = reply.info
            elif flags & FragmentationFlags.FIRST:
                raise ValueError("Unexpected FIRST fragment in fragmented response")

            response_data.extend(reply.embedded_data)
            received_size = len(response_data)
            if flags & FragmentationFlags.LAST:
                if received_size != expected_size:
                    raise ValueError(
                        f"Response data size mismatch: expected {expected_size} bytes, got {received_size}"
                    )
                break
            if not reply.embedded_data or received_size >= expected_size:
                raise ValueError("Fragmented response made no progress or is missing its LAST fragment")
            network_rsp = self.send_receive_fragment_step(1, 0, 0, b"")

        rsp = MessageRouterResponse.unpack(response_data)
        expected_service = embedded_service_id | 0x80
        if rsp.service != expected_service:
            raise ValueError(
                f"Unexpected embedded response service: expected 0x{expected_service:02X}, "
                f"got 0x{rsp.service:02X}"
            )
        if rsp.general_status != 0:
            raise CIPError(rsp.general_status, rsp.extended_status)

        if rsp_dt is not None:
            return rsp_dt.unpack(rsp.response_data)
        return rsp.response_data

    def send_receive_fragment_step(self, version, flags, info, fragment_data):
        req = SendReceiveFragmentPacket(version, flags, info=info,
                embedded_data=fragment_data)
        return self.client.cip_service(self.services.SEND_RECEIVE_FRAGMENT,
                self.class_id, instance_id=1, data=req.pack())