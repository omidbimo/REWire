import logging
logger = logging.getLogger(__name__)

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
        count = UINT(len(items))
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

    @classmethod
    def dissect(cls, bstream):
        return cls.unpack_prefix(bstream)


class Object0x0002(CIPObjectCommon):
    class_id = 0x02
    revision = 1
    class_name = "Message Router Object"
    services = Object0x0002_Services

    _class_attributes = CIPClassAttributes

    _instance_attributes = (
        (1,  "object_list",         ObjectList),
        (2,  "number_available",    UINT),
        (3,  "number_active",       UINT),
        (4,  "active_connections",  ARRAY),
        )

    def send_receive_fragment(self, embedded_service_id, embedded_class_id,
            embedded_instance_id, embedded_attribute_id=None, embedded_data=b'', rsp_dt=None):

        embed_req = MessageRouterRequest(service=embedded_service_id)
        embed_req.request_path.add_application_path(embedded_class_id,
                embedded_instance_id, embedded_attribute_id)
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
        fragmentation_flags = 0
        fragment_offset = 0
        last_packet = False
        while not (fragmentation_flags & FragmentationFlags.LAST):
            fragment_size = min(max_fragment_size, len(embed_req)-fragment_offset)
            if len(embed_req) <= max_fragment_size:
                info = len(embed_req)
                fragmentation_flags = FragmentationFlags.FIRST | FragmentationFlags.LAST
                last_packet = True
            elif fragment_offset == 0:
                info = len(embed_req)
                fragmentation_flags = FragmentationFlags.FIRST
            elif fragment_offset < len(embed_req):
                info = fragment_offset,
                fragmentation_flags = 0
            else:
                info = fragment_offset,
                fragmentation_flags = FragmentationFlags.LAST
                last_packet = True

            fragment_data = embed_req[fragment_offset:fragment_offset+fragment_size]
            fragment_offset += fragment_size

            network_rsp = self.send_receive_fragment_step(1, fragmentation_flags,
                    info, fragment_data)

        embedded_data = BYTES()
        embedded_data_size = 0

        while True:
            fragmentation_rsp = SendReceiveFragmentPacket().unpack(network_rsp)

            if fragmentation_rsp.fragmentation_flags & FragmentationFlags.FIRST:
                if len(embedded_data) != 0:
                    raise Exception("Unexpected FIRST packet instead of a MIDDLE or a LAST packet.")
                embedded_data_size = fragmentation_rsp.info
            embedded_data += fragmentation_rsp.embedded_data
            if fragmentation_rsp.fragmentation_flags & FragmentationFlags.LAST:
                if len(embedded_data) != embedded_data_size:
                    raise Exception("Response data size mismatch! expected:{} bytes, got:{} bytes".format(rsp_size, rsp_size))
                break
            network_rsp = self.send_receive_fragment_step(1, 0, 0, 0)

        rsp = MessageRouterResponse().unpack(embedded_data)

        if rsp.service != embedded_service_id | 0x80:
            raise Exception("Unexpected service id in response to a send_receive_fragment_request."
                    "expected:0x{:02X}, got:0x{:02X}".format(embedded_service_id | 0x80, rsp.service))
        if rsp.general_status != 0:
            if rsp.general_status == 0x1E:
                raise CIPError(rsp.general_status, rsp.extended_status)

        if rsp_dt:
            return rsp_dt().unpack(rsp.response_data)

        return rsp.response_data

    def send_receive_fragment_step(self, version, flags, info, fragment_data):
        req = SendReceiveFragmentPacket(version, flags, info=info,
                embedded_data=fragment_data)
        return self.client.cip_service(self.services.SEND_RECEIVE_FRAGMENT,
                self.class_id, instance_id=1, data=req.pack())