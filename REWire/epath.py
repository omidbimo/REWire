"""CIP path segments and their packed and padded encodings."""

from .cip_types import BYTE, UDINT, UINT, USINT, CIPDataTypeId
from .rw_packet import Packet, _reject_trailing_bytes, _split_prefix


class CIPSegment(Packet):
    SEGMENT_TYPE_MASK = 0xE0
    SEGMENT_FORMAT_MASK = 0x1F

    SEGMENT_TYPE_PORT = 0
    SEGMENT_TYPE_LOGICAL = 1
    SEGMENT_TYPE_NETWORK = 2
    SEGMENT_TYPE_SYMBOLIC = 3
    SEGMENT_TYPE_DATA = 4

    def __init__(self, type_format=0, value=0):
        self.value = value
        self.type_format = type_format

    def pack(self, padded=False):
        raise NotImplementedError

    @classmethod
    def unpack_prefix(cls, bstream, *, padded=False):
        type_format, _ = USINT.unpack_prefix(bstream)
        segment_type = (type_format & cls.SEGMENT_TYPE_MASK) >> 5
        if segment_type == CIPSegment.SEGMENT_TYPE_LOGICAL:
            return LogicalSegment.unpack_prefix(bstream, padded=padded)
        else:
            raise Exception(f"Unexpected segment type {segment_type} when unpacking {cls.__name__}!")

    @classmethod
    def dissect(cls, bstream, padded=False):
        return cls.unpack_prefix(bstream, padded=padded)

    def __len__(self):
        return len(self.pack())

    def __str__(self):
        return " ".join(f"{octet:02X}" for octet in self.pack())

    def __repr__(self):
        return f"{self.__class__.__name__}(type_format=0x{self.type_format:01X}, value=0x{self.value:01X})"


class LogicalSegment(CIPSegment):
    LOGICAL_TYPE_MASK = 0x1C
    LOGICAL_FORMAT_MASK = 0x03

    FORMAT_8_BIT = 0
    FORMAT_16_BIT = 1
    FORMAT_32_BIT = 2
    FORMAT_8_BIT_SERVICE_ID = 0
    FORMAT_ELECTRONIC_KEY = 0

    TYPE_CLASS_ID = 0
    TYPE_INSTANCE_ID = 1
    TYPE_MEMBER_ID = 2
    TYPE_CONNECTION_POINT = 3
    TYPE_ATTRIBUTE_ID = 4
    TYPE_SPECIAL = 5
    TYPE_SERVICE_ID = 6
    TYPE_EXTENDED_LOGICAL = 7

    EXTENDED_TYPE_ARRAY_INDEX = 1
    EXTENDED_TYPE_INDIRECT_ARRAY_INDEX = 2
    EXTENDED_TYPE_BIT_INDEX = 3
    EXTENDED_TYPE_INDIRECT_BIT_INDEX = 4
    EXTENDED_TYPE_STRUCTURE_MEMBER_NUMBER = 5
    EXTENDED_TYPE_STRUCTURE_MEMBER_HANDLE = 6

    def __init__(self, value=0, logical_type=0, logical_format=0):
        if logical_type > 7:
            raise Exception(f"Invalid logical type! {logical_type} is larger than max. logical type.")
        if logical_format > LogicalSegment.FORMAT_32_BIT:
            raise Exception(f"{logical_format} is an invalid Logical Format!")
        if (
            (logical_format == LogicalSegment.FORMAT_8_BIT and value > USINT._max)
            or (logical_format == LogicalSegment.FORMAT_16_BIT and value > UINT._max)
            or (logical_format == LogicalSegment.FORMAT_32_BIT and value > UDINT._max)
        ):
            raise Exception(f"Logical format {logical_format} can not handle given value {value}!")
        super().__init__(CIPSegment.SEGMENT_TYPE_LOGICAL << 5 | logical_type << 2 | logical_format, value)

    def pack(self, padded=False):
        packed = USINT(self.type_format).pack()
        logical_format = self.type_format & self.LOGICAL_FORMAT_MASK
        if logical_format == LogicalSegment.FORMAT_8_BIT:
            packed += USINT(self.value).pack()
        elif logical_format == LogicalSegment.FORMAT_16_BIT:
            if padded is True:
                packed += USINT(0).pack()
            packed += UINT(self.value).pack()
        elif logical_format == LogicalSegment.FORMAT_32_BIT:
            if padded is True:
                packed += USINT(0).pack()
            packed += UDINT(self.value).pack()
        else:
            raise Exception("Unexpected Logical Format!")
        return packed

    @classmethod
    def unpack_prefix(cls, bstream, *, padded=False):
        type_format, _ = USINT.unpack_prefix(bstream) # Do not consume the byte yet
        if ((type_format & cls.LOGICAL_TYPE_MASK) >> 2) == cls.TYPE_SPECIAL:
            return ElectronicKeySegment.unpack_prefix(bstream)

        type_format, bstream = USINT.unpack_prefix(bstream)

        logical_type = (type_format & LogicalSegment.LOGICAL_TYPE_MASK) >> 2

        if (
            logical_type != cls.TYPE_CLASS_ID
            and logical_type != cls.TYPE_INSTANCE_ID
            and logical_type != cls.TYPE_MEMBER_ID
            and logical_type != cls.TYPE_CONNECTION_POINT
            and logical_type != cls.TYPE_ATTRIBUTE_ID
        ):
            raise Exception(f"Unexpected Logical Segment type: {logical_type}")

        logical_format = type_format & LogicalSegment.LOGICAL_FORMAT_MASK
        if logical_format == LogicalSegment.FORMAT_8_BIT:
            value, bstream = USINT.unpack_prefix(bstream)
        if logical_format == LogicalSegment.FORMAT_16_BIT:
            if padded is True:
                _, bstream = USINT.unpack_prefix(bstream)
            value, bstream = UINT.unpack_prefix(bstream)
        if logical_format == LogicalSegment.FORMAT_32_BIT:
            if padded is True:
                _, bstream = USINT.unpack_prefix(bstream)
            value, bstream = UDINT.unpack_prefix(bstream)

        if logical_type == cls.TYPE_CLASS_ID:
            return ClassIDSegment(value, logical_format), bstream
        if logical_type == cls.TYPE_INSTANCE_ID:
            return InstanceIDSegment(value, logical_format), bstream
        if logical_type == cls.TYPE_MEMBER_ID:
            return MemberIDSegment(value, logical_format), bstream
        if logical_type == cls.TYPE_CONNECTION_POINT:
            return ConnectionPointSegment(value, logical_format), bstream
        if logical_type == cls.TYPE_ATTRIBUTE_ID:
            return AttributeIDSegment(value, logical_format), bstream

    """
    def __repr__(self):
        return f"{self.__class__.__name__}(value=0x{self.value:01X}, logical_type=0x{self.logical_type:01X}, logical_format=0x{self.logical_format:01X})"
    """


class ClassIDSegment(LogicalSegment):
    def __init__(self, value=0, logical_format=None):
        if logical_format is None:
            if value <= 0xFF:
                logical_format = LogicalSegment.FORMAT_8_BIT
            elif value <= 0xFFFF:
                logical_format = LogicalSegment.FORMAT_16_BIT
            elif value <= 0xFFFFFFFF:
                logical_format = LogicalSegment.FORMAT_32_BIT
            else:
                raise Exception(f"Value larger than 32-bit! {value}")

        super().__init__(value, LogicalSegment.TYPE_CLASS_ID, logical_format)

    @classmethod
    def unpack_prefix(cls, bstream, *, padded=False):
        type_format, _ = USINT.unpack_prefix(bstream) # Do not consume the byte yet
        logical_type = (type_format & LogicalSegment.LOGICAL_TYPE_MASK) >> 2
        if logical_type != cls.TYPE_CLASS_ID:
            raise Exception(f"Unexpected segment type {logical_type} when unpacking {cls.__name__}!")

        return super(ClassIDSegment, cls).unpack_prefix(bstream, padded=padded)

    def __repr__(self):
        return f"{self.__class__.__name__}(value=0x{self.value:01X}, logical_format=0x{(self.type_format & LogicalSegment.LOGICAL_FORMAT_MASK):01X})"


class InstanceIDSegment(LogicalSegment):
    def __init__(self, value=0, logical_format=None):
        if logical_format is None:
            if value <= 0xFF:
                logical_format = LogicalSegment.FORMAT_8_BIT
            elif value <= 0xFFFF:
                logical_format = LogicalSegment.FORMAT_16_BIT
            elif value <= 0xFFFFFFFF:
                logical_format = LogicalSegment.FORMAT_32_BIT
            else:
                raise Exception(f"Value larger than 32-bit! {value}")

        super().__init__(value, LogicalSegment.TYPE_INSTANCE_ID, logical_format)

    @classmethod
    def unpack_prefix(cls, bstream, *, padded=False):
        type_format, _ = USINT.unpack_prefix(bstream) # Do not consume the byte yet
        logical_type = (type_format & LogicalSegment.LOGICAL_TYPE_MASK) >> 2
        if logical_type != cls.TYPE_INSTANCE_ID:
            raise Exception(f"Unexpected segment type {logical_type} when unpacking {cls.__name__}!")

        return super().unpack_prefix(bstream, padded=padded)

    def __repr__(self):
        return f"{self.__class__.__name__}(value=0x{self.value:01X}, logical_format=0x{(self.type_format & LogicalSegment.LOGICAL_FORMAT_MASK):01X})"


class AttributeIDSegment(LogicalSegment):
    def __init__(self, value=0, logical_format=None):
        if logical_format is None:
            if value <= 0xFF:
                logical_format = LogicalSegment.FORMAT_8_BIT
            elif value <= 0xFFFF:
                logical_format = LogicalSegment.FORMAT_16_BIT
            elif value <= 0xFFFFFFFF:
                logical_format = LogicalSegment.FORMAT_32_BIT
            else:
                raise Exception(f"Value larger than 32-bit! {value}")

        super().__init__(value, LogicalSegment.TYPE_ATTRIBUTE_ID, logical_format)

    @classmethod
    def unpack_prefix(cls, bstream, *, padded=False):
        type_format, _ = USINT.unpack_prefix(bstream) # Do not consume the byte yet
        logical_type = (type_format & LogicalSegment.LOGICAL_TYPE_MASK) >> 2
        if logical_type != cls.TYPE_ATTRIBUTE_ID:
            raise Exception(f"Unexpected segment type {logical_type} when unpacking {cls.__name__}!")

        return super().unpack_prefix(bstream, padded=padded)

    def __repr__(self):
        return f"{self.__class__.__name__}(value=0x{self.value:01X}, logical_format=0x{(self.type_format & LogicalSegment.LOGICAL_FORMAT_MASK):01X})"


class MemberIDSegment(LogicalSegment):
    def __init__(self, value=0, logical_format=None):
        if logical_format is None:
            if value <= 0xFF:
                logical_format = LogicalSegment.FORMAT_8_BIT
            elif value <= 0xFFFF:
                logical_format = LogicalSegment.FORMAT_16_BIT
            elif value <= 0xFFFFFFFF:
                logical_format = LogicalSegment.FORMAT_32_BIT
            else:
                raise Exception("Value larger than 32-bit! {}".format(value))

        super().__init__(value, LogicalSegment.TYPE_MEMBER_ID, logical_format)

    @classmethod
    def unpack_prefix(cls, bstream, *, padded=False):
        type_format, _ = USINT.unpack_prefix(bstream) # Do not consume the byte yet
        logical_type = (type_format & LogicalSegment.LOGICAL_TYPE_MASK) >> 2
        if logical_type != cls.TYPE_MEMBER_ID:
            raise Exception("Unexpected segment type {} when unpacking {}!".format(logical_type, cls.__name__))

        return super().unpack_prefix(bstream, padded=padded)

    def __repr__(self):
        return f"{self.__class__.__name__}(value=0x{self.value:01X}, logical_format=0x{(self.type_format & LogicalSegment.LOGICAL_FORMAT_MASK):01X})"


class ConnectionPointSegment(LogicalSegment):
    def __init__(self, value=0, logical_format=None):
        if logical_format is None:
            if value <= 0xFF:
                logical_format = LogicalSegment.FORMAT_8_BIT
            elif value <= 0xFFFF:
                logical_format = LogicalSegment.FORMAT_16_BIT
            elif value <= 0xFFFFFFFF:
                logical_format = LogicalSegment.FORMAT_32_BIT
            else:
                raise Exception("Value larger than 32-bit! {}".format(value))

        super().__init__(value, LogicalSegment.TYPE_CONNECTION_POINT, logical_format)

    @classmethod
    def unpack_prefix(cls, bstream, *, padded=False):
        type_format, _ = USINT.unpack_prefix(bstream) # Do not consume the byte yet
        logical_type = (type_format & LogicalSegment.LOGICAL_TYPE_MASK) >> 2
        if logical_type != cls.TYPE_CONNECTION_POINT:
            raise Exception("Unexpected segment type {} when unpacking {}!".format(logical_type, cls.__name__))

        return super().unpack_prefix(bstream, padded=padded)

    def __repr__(self):
        return f"{self.__class__.__name__}(value=0x{self.value:01X}, logical_format=0x{(self.type_format & LogicalSegment.LOGICAL_FORMAT_MASK):01X})"


class ElectronicKeySegment(LogicalSegment):
    FORMAT_REQUIRED = 4
    FORMAT_OPTIONAL = 5

    def __init__(self, key_format, vendor_id=0, device_type=0, product_code=0, major_rev=0, minor_rev=0, serial_number=0):
        if key_format != ElectronicKeySegment.FORMAT_REQUIRED and key_format != ElectronicKeySegment.FORMAT_OPTIONAL:
            raise Exception("Unknown Electronic Key format {}!".format(key_format))
        self.key_format = USINT(key_format)
        self.vendor_id = UINT(vendor_id)
        self.device_type = UINT(device_type)
        self.product_code = UINT(product_code)
        self.major_rev = BYTE(major_rev)
        self.minor_rev = BYTE(minor_rev)
        self.serial_number = UDINT(serial_number)

    def pack(self, padded=False):
        packed = USINT((CIPSegment.SEGMENT_TYPE_LOGICAL << 5) | (LogicalSegment.TYPE_SPECIAL << 2) | LogicalSegment.FORMAT_ELECTRONIC_KEY).pack()
        packed += self.key_format.pack()
        packed += self.vendor_id.pack()
        packed += self.device_type.pack()
        packed += self.product_code.pack()
        packed += self.major_rev.pack() + self.minor_rev.pack()
        return packed

    @classmethod
    def unpack_prefix(cls, bstream):
        try:
            return ElectronicKey4Segment.unpack_prefix(bstream)
        except TypeError:
            pass

        try:
            return ElectronicKey5Segment.unpack_prefix(bstream)
        except TypeError:
            pass

        raise TypeError("Unable to unpack an Electronic Key from bstream!")

    @classmethod
    def dissect(cls, bstream):
        return cls.unpack_prefix(bstream)

    def __len__(self):
        return len(self.pack())


class ElectronicKey4Segment(ElectronicKeySegment):
    def __init__(self, vendor_id, device_type, product_code, major_rev, minor_rev):
        super(ElectronicKey4Segment, self).__init__(ElectronicKeySegment.FORMAT_REQUIRED, vendor_id, device_type, product_code, major_rev, minor_rev)

    @classmethod
    def unpack_prefix(cls, bstream):
        segment_id, bstream = USINT.unpack_prefix(bstream)
        if ((segment_id & LogicalSegment.LOGICAL_TYPE_MASK) >> 2) != LogicalSegment.TYPE_SPECIAL or (segment_id & LogicalSegment.LOGICAL_FORMAT_MASK) != 0:
            raise TypeError(f"Unexpected segment type {segment_id} when unpacking {cls.__name__}!")

        key_format, bstream = USINT.unpack_prefix(bstream)
        if key_format != ElectronicKeySegment.FORMAT_REQUIRED:
            raise ValueError(f"Unexpected Electronic Format! expected:0x04, got:0x{key_format:02X}")

        vendor_id, bstream = UINT.unpack_prefix(bstream)
        device_type, bstream = UINT.unpack_prefix(bstream)
        product_code, bstream = UINT.unpack_prefix(bstream)
        major_rev, bstream = BYTE.unpack_prefix(bstream)
        minor_rev, bstream = BYTE.unpack_prefix(bstream)
        return cls(vendor_id, device_type, product_code, major_rev, minor_rev), bstream

    def __repr__(self):
        return (
            f"{self.__class__.__name__}(key_format={self.key_format}, "
            f"vendor_id={self.vendor_id}, "
            f"device_type={self.device_type}, "
            f"product_code={self.product_code}, "
            f"major_rev ={self.major_rev}, "
            f"minor_rev={self.minor_rev})"
        )


class ElectronicKey5Segment(ElectronicKeySegment):
    def __init__(self, vendor_id, device_type, product_code, major_rev, minor_rev, serial_number):
        super().__init__(ElectronicKeySegment.FORMAT_OPTIONAL, vendor_id, device_type, product_code, major_rev, minor_rev, serial_number)

    def pack(self, padded=False):
        return super().pack() + UDINT(self.serial_number).pack()

    @classmethod
    def unpack_prefix(cls, bstream):
        segment_id, bstream = USINT.unpack_prefix(bstream)
        if ((segment_id & LogicalSegment.LOGICAL_TYPE_MASK) >> 2) != LogicalSegment.TYPE_SPECIAL or (segment_id & LogicalSegment.LOGICAL_FORMAT_MASK) != 0:
            raise TypeError(f"Unexpected segment type {segment_id} when unpacking {cls.__name__}!")

        key_format, bstream = USINT.unpack_prefix(bstream)
        if key_format != ElectronicKeySegment.FORMAT_OPTIONAL:
            raise ValueError(f"Unexpected Electronic Format! expected:0x04, got:0x{key_format:02X}")

        vendor_id, bstream = UINT.unpack_prefix(bstream)
        device_type, bstream = UINT.unpack_prefix(bstream)
        product_code, bstream = UINT.unpack_prefix(bstream)
        major_rev, bstream = BYTE.unpack_prefix(bstream)
        minor_rev, bstream = BYTE.unpack_prefix(bstream)
        serial_number, bstream = UDINT.unpack_prefix(bstream)
        return cls(vendor_id, device_type, product_code, major_rev, minor_rev, serial_number), bstream

    def __repr__(self):
        return (
            f"{self.__class__.__name__}(key_format={self.key_format}, "
            f"vendor_id={self.vendor_id}, "
            f"device_type={self.device_type}, "
            f"product_code={self.product_code}, "
            f"major_rev ={self.major_rev}, "
            f"minor_rev={self.minor_rev}, "
            f"serial_number={self.serial_number})"
        )


class EPATH:
    _id = CIPDataTypeId.EPATH
    _path_header_size = USINT.wire_size
    _padded = False

    def __init__(self, segments=None):
        self._segments = []
        if segments is not None:
            self.extend(segments)

    def __iter__(self):
        return iter(self._segments)

    def __getitem__(self, index):
        return self._segments[index]

    @property
    def segment_count(self):
        return len(self._segments)

    def __bool__(self):
        return bool(self._segments)

    def __len__(self):
        return len(self.pack())

    def append(self, segment):
        if not isinstance(segment, CIPSegment):
            raise TypeError("EPATH expects CIP segments")
        self._segments.append(segment)

    def extend(self, segments):
        segments = list(segments)
        if any(not isinstance(segment, CIPSegment) for segment in segments):
            raise TypeError("EPATH expects CIP segments")
        self._segments.extend(segments)

    def __iadd__(self, other):
        if isinstance(other, CIPSegment):
            self.append(other)
        elif isinstance(other, (EPATH, list, tuple)):
            self.extend(other)
        else:
            return NotImplemented
        return self

    def __add__(self, other):
        result = type(self)()
        result.extend(self)
        return result.__iadd__(other)

    def add_class_id(self, value):
        self.append(ClassIDSegment(value))

    def add_instance_id(self, value):
        self.append(InstanceIDSegment(value))

    def add_attribute_id(self, value):
        self.append(AttributeIDSegment(value))

    def add_member_id(self, value):
        self.append(MemberIDSegment(value))

    def add_connection_point(self, value):
        self.append(ConnectionPointSegment(value))

    def pack(self):
        data = b"".join(segment.pack(padded=self._padded) for segment in self)
        if len(data) % 2:
            raise ValueError(f"{type(self).__name__} must contain a whole number of words")
        reserved = bytes(self._path_header_size - USINT.wire_size)
        return USINT(len(data) // 2).pack() + reserved + data

    @classmethod
    def unpack_prefix(cls, bstream, *, length=None):
        path_words, data = USINT.unpack_prefix(bstream)
        path_size = 2 * path_words
        size = cls._path_header_size + path_size
        if length is not None and length != size:
            raise ValueError(f"{cls.__name__}: expected length {size}, got {length}")

        _, data = _split_prefix(data, cls._path_header_size - USINT.wire_size)
        path_data, remaining = _split_prefix(data, path_size)
        path = cls()
        while path_data:
            segment, path_data = CIPSegment.unpack_prefix(path_data, padded=cls._padded)
            path.append(segment)
        return path, remaining

    @classmethod
    def unpack(cls, bstream):
        path, remaining = cls.unpack_prefix(bstream)
        _reject_trailing_bytes(remaining, cls)
        return path

    @classmethod
    def dissect(cls, bstream):
        return cls.unpack_prefix(bstream)

    def __repr__(self):
        return f"{type(self).__name__}({self._segments!r})"

    def __str__(self):
        return " ".join(segment.pack(padded=self._padded).hex(" ").upper() for segment in self)


class PackedEPATH(EPATH):
    pass


class PaddedEPATH(EPATH):
    _padded = True


class RequestPath(PaddedEPATH):
    """Build an explicit request path in the usual segment order."""

    def __init__(self, class_id=None, instance_id=None, attribute_id=None, member_id=None, ekey=None):
        super().__init__()
        if ekey is not None:
            if not isinstance(ekey, ElectronicKeySegment):
                raise TypeError("ekey must be an electronic key segment")
            self.append(ekey)
        for value, add in (
            (class_id, self.add_class_id),
            (instance_id, self.add_instance_id),
            (attribute_id, self.add_attribute_id),
            (member_id, self.add_member_id),
        ):
            if value is not None:
                add(value)

    @property
    def class_id(self):
        for segment in self:
            if isinstance(segment, CLASS_ID_SEGMENT):
                return segment.value
        return None

    @property
    def instance_id(self):
        for segment in self:
            if isinstance(segment, INSTANCE_ID_SEGMENT):
                return segment.value
        return None

    @property
    def attribute_id(self):
        for segment in self:
            if isinstance(segment, ATTRIBUTE_ID_SEGMENT):
                return segment.value
        return None

    @property
    def member_id(self):
        for segment in self:
            if isinstance(segment, MEMBER_ID_SEGMENT):
                return segment.value
        return None

    @property
    def class_segment(self):
        for segment in self:
            if isinstance(segment, CLASS_ID_SEGMENT):
                return segment
        return None

    @property
    def instance_segment(self):
        for segment in self:
            if isinstance(segment, INSTANCE_ID_SEGMENT):
                return segment
        return None

    @property
    def attribute_segment(self):
        for segment in self:
            if isinstance(segment, ATTRIBUTE_ID_SEGMENT):
                return segment
        return None

    @property
    def member_segment(self):
        for segment in self:
            if isinstance(segment, MEMBER_ID_SEGMENT):
                return segment
        return None

    @property
    def key_segment(self):
        for segment in self:
            if isinstance(segment, ELECTRONIC_KEY_SEGMENT):
                return segment
        return None


CIP_SEGMENT = CIPSegment
LOGICAL_SEGMENT = LogicalSegment
CLASS_ID_SEGMENT = ClassIDSegment
INSTANCE_ID_SEGMENT = InstanceIDSegment
ATTRIBUTE_ID_SEGMENT = AttributeIDSegment
MEMBER_ID_SEGMENT = MemberIDSegment
CONNECTION_POINT_SEGMENT = ConnectionPointSegment
ELECTRONIC_KEY_SEGMENT = ElectronicKeySegment
ELECTRONIC_KEY_4 = ElectronicKey4Segment
ELECTRONIC_KEY_5 = ElectronicKey5Segment
