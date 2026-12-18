import logging
logger = logging.getLogger(__name__)

from .rw_enum import REnum
from .rw_packet import Packet, _split_prefix, _reject_trailing_bytes

__all__ = [
    "SINT",
    "INT",
    "DINT",
    "LINT",
    "USINT",
    "BOOL",
    "UINT",
    "UDINT",
    "ULINT",
    "BYTE",
    "WORD",
    "DWORD",
    "LWORD",
    "STIME",
    "ITIME",
    "TIME",
    "DATE",
    "ARRAY",
    "BYTES",
    "Padding2",
    "Padding3",
    "STRING",
    "SHORT_STRING",
    "STRING2",
    "STRINGN",
    "STRINGI",
    "CLASS_ID_SEGMENT",
    "INSTANCE_ID_SEGMENT",
    "ATTRIBUTE_ID_SEGMENT",
    "MEMBER_ID_SEGMENT",
    "CONNECTION_POINT_SEGMENT",
    "ELECTRONIC_KEY_SEGMENT",
    "ELECTRONIC_KEY_4",
    "ELECTRONIC_KEY_5",
    "PackedEPATH",
    "PaddedEPATH",
    "RequestPath",
]

class CIPDataTypeId(REnum):
    UTIME         = 0xC0
    BOOL          = 0xC1
    SINT          = 0xC2
    INT           = 0xC3
    DINT          = 0xC4
    LINT          = 0xC5
    USINT         = 0xC6
    UINT          = 0xC7
    UDINT         = 0xC8
    ULINT         = 0xC9
    REAL          = 0xCA
    LREAL         = 0xCB
    STIME         = 0xCC
    DATE          = 0xCD
    TIME_OF_DAY   = 0xCE
    DATE_AND_TIME = 0xCF
    STRING        = 0xD0
    BYTE          = 0xD1
    WORD          = 0xD2
    DWORD         = 0xD3
    LWORD         = 0xD4
    STRING2       = 0xD5
    FTIME         = 0xD6
    LTIME         = 0xD7
    ITIME         = 0xD8
    STRINGN       = 0xD9
    SHORT_STRING  = 0xDA
    TIME          = 0xDB
    EPATH         = 0xDC
    ENGUNIT       = 0xDD
    STRINGI       = 0xDE
    NTIME         = 0xDF

class CIPInt(int):

    def __new__(cls, value=0):
        if not isinstance(value, int):
            raise TypeError(f"CIP type requires an int, got {type(value).__name__}")
        if not cls._min <= value <= cls._max:
            raise ValueError(f"CIP type value {value} out of range [{cls._min}, {cls._max}]")
        return super().__new__(cls, value)

    def __init_subclass__(cls):
        super().__init_subclass__()
        cls.wire_size = cls._len
        cls.supports_byte_order = cls._len > 1

    def pack(self, *, byte_order="little"):
        return self.to_bytes(self._len, byte_order, signed=self._min < 0)

    @classmethod
    def unpack_prefix(cls, bstream, *, length=None, byte_order="little"):
        if length is not None and length != cls._len:
            raise ValueError(f"{cls.__name__}: expected length {cls._len}, got {length}")
        data, remaining = _split_prefix(bstream, cls._len)
        return cls(int.from_bytes(data, byte_order, signed=cls._min < 0)), remaining

    @classmethod
    def dissect(cls, bstream):
        return cls.unpack_prefix(bstream)

    @classmethod
    def unpack(cls, bstream, *, byte_order="little"):
        value, remaining = cls.unpack_prefix(bstream, byte_order=byte_order)
        _reject_trailing_bytes(remaining, cls)
        return value

    def __add__(self, other):
        if not isinstance(other, type(self)) and not isinstance(other, int):
            raise Exception(f"Invalid operation between {type(self)} and {type(other)}.")
        return type(self)(int(self) + int(other))

    def __radd__(self, other):
        if not isinstance(other, type(self)) and not isinstance(other, int):
            raise Exception(f"Invalid operation between {type(self)} and {type(other)}.")
        return type(self)(int(other) + int(self))

    def __iadd__(self, other):
        if not isinstance(other, type(self)) and not isinstance(other, int):
            raise Exception(f"Invalid operation between {type(self)} and {type(other)}.")
        return type(self)(int(self) + int(other))

    @classmethod
    def __len__(cls):
        return cls._len

    def __str__(self):
        return f"{int(self)}"

    def __repr__(self):
        return f"{self.__class__.__name__}({int(self)})"


class SINT(CIPInt):
    _id = CIPDataTypeId.SINT
    _min = -128
    _max = 127
    _len = 1


class INT(CIPInt):
    _id = CIPDataTypeId.INT
    _min = -32768
    _max = 32767
    _len = 2


class DINT(CIPInt):
    _id = CIPDataTypeId.DINT
    _min = -2147483648
    _max = 2147483647
    _len = 4


class LINT(CIPInt):
    _id = CIPDataTypeId.LINT
    _id = 0xD5
    _min = -9223372036854775808
    _max = 9223372036854775807
    _len = 8


class USINT(CIPInt):
    _id = CIPDataTypeId.USINT
    _min = 0
    _max = 255
    _len = 1


class BOOL(USINT):
    _id = CIPDataTypeId.BOOL
    _min = 0
    _max = 1
    _len = 1


class UINT(CIPInt):
    _id = CIPDataTypeId.UINT
    _min = 0
    _max = 65535
    _len = 2


class UDINT(CIPInt):
    _id = CIPDataTypeId.UDINT
    _min = 0
    _max = 4294967295
    _len = 4


class ULINT(CIPInt):
    _id = CIPDataTypeId.ULINT
    _min = 0
    _max = 18446744073709551615
    _len = 8


class BYTE(USINT):
    _id = CIPDataTypeId.BYTE


class WORD(UINT):
    _id = CIPDataTypeId.WORD


class DWORD(UDINT):
    _id = CIPDataTypeId.DWORD


class LWORD(ULINT):
    _id = CIPDataTypeId.LWORD


class STIME(ULINT):
    _id = CIPDataTypeId.STIME


class ITIME(INT):
    _id = CIPDataTypeId.ITIME


class TIME(DINT):
    _id = CIPDataTypeId.TIME


class DATE():
    _id = CIPDataTypeId.DATE
    #TODO

class ARRAY(list):

    def __init__(self, dtype: type=BYTE, items=None):
        self.dtype = dtype
        items = items or []
        self._validate_items(items)
        super().__init__(items)

    @property
    def item_count(self):
        return list.__len__(self)

    def __bool__(self):
        return self.item_count != 0

    def __len__(self):
        return len(self.pack())

    def _validate_item(self, item):
        if self.dtype and not isinstance(item, self.dtype):
            raise TypeError(f"CipARRAY expects {self.dtype.__name__}, got {type(item).__name__}")

    def _validate_items(self, items):
        for item in items:
            self._validate_item(item)

    # --- mutation methods ---
    def append(self, item):
        self._validate_item(item)
        super().append(item)

    def insert(self, index, item):
        self._validate_item(item)
        super().insert(index, item)

    def extend(self, items):
        self._validate_items(items)
        super().extend(items)

    def remove(self, item):
        self._validate_item(item)
        super().remove(item)

    def __setitem__(self, index, item):
        self._validate_item(item)
        super().__setitem__(index, item)

    def __iadd__(self, other):
        if isinstance(other, list):
            self.extend(other)
        elif isinstance(other, self.dtype):
            self.append(other)
        return self

    @classmethod
    def unpack(cls, bstream, *, dtype=None, count=None):
        if dtype is None and count is None:
            value, remaining = cls.unpack_prefix(bstream)
        else:
            value, remaining = cls.unpack_prefix(bstream, dtype=dtype, count=count)
        _reject_trailing_bytes(remaining, cls)
        return value

    def pack(self):
        packed = bytes()
        for item in self:
            packed += item.pack()
        return packed

    @classmethod
    def unpack_prefix(cls, bstream, *, dtype=None, count=None, length=None):
        data, remaining = _split_prefix(bstream, length)
        if dtype is None:
            if cls is ARRAY or count is not None:
                raise TypeError("ARRAY decoding requires an element dtype")
            # Array subtypes with legacy decoders still supply their own layout.
            value, data = cls.dissect(data)
        else:
            if count is not None and count < 0:
                raise ValueError(f"{cls.__name__}: negative element count {count}")
            decode = getattr(dtype, "unpack_prefix", None)
            if decode is None:
                decode = dtype.dissect

            items = []
            while (count is None and data) or (count is not None and len(items) < count):
                item, rest = decode(data)
                if count is None and len(rest) >= len(data):
                    raise ValueError(f"{dtype.__name__} did not consume any array bytes")
                items.append(item)
                data = rest
            value = cls(dtype=dtype, items=items) if cls is ARRAY else cls(items)

        if length is None:
            return value, data
        _reject_trailing_bytes(data, cls)
        return value, remaining

    @classmethod
    def dissect(cls, bstream, dtype, length=None):
        return ARRAY.unpack_prefix.__func__(
            cls, bstream, dtype=dtype, count=length
        )

    def __str__(self):
        return "[" + ", ".join(str(item) for item in self) + "]"

    def __repr__(self):
        entries = "[" + ", ".join(f"{self.__class__.__name__}.{repr(item)}" for item in self) + "]"
        return f"{self.__class__.__name__}({entries})"


class BYTES(bytearray):
    wire_size = None

    def __init__(self, value=0, length=None):
        length = self._resolve_length(length)
        if not isinstance(value, (bytes, bytearray)) and hasattr(value, "pack"):
            value = value.pack()
        if isinstance(value, int):
            if length is None:
                length = (value.bit_length() + 7) // 8
            value = value.to_bytes(length, byteorder="little")
        elif self.wire_size is None and length is not None:
            value = value[:length]
        if isinstance(value, str):
            super().__init__(value, encoding="ascii")
        else:
            super().__init__(value)
        self._validate_size()

    @classmethod
    def _resolve_length(cls, length):
        if cls.wire_size is None:
            return length
        if length is not None and length != cls.wire_size:
            raise ValueError(f"{cls.__name__}: expected length {cls.wire_size}, got {length}")
        return cls.wire_size

    def _validate_size(self):
        if self.wire_size is not None and len(self) != self.wire_size:
            raise ValueError(f"{type(self).__name__} requires exactly {self.wire_size} bytes")

    def pack(self):
        self._validate_size()
        return bytes(self)

    @classmethod
    def unpack(cls, bstream):
        value, remaining = cls.unpack_prefix(bstream)
        _reject_trailing_bytes(remaining, cls)
        return value

    @classmethod
    def unpack_prefix(cls, bstream, *, length=None):
        length = cls._resolve_length(length)
        if length is None:
            return cls.dissect(bstream)
        data, remaining = _split_prefix(bstream, length)
        value, unused = cls.dissect(data)
        _reject_trailing_bytes(unused, cls)
        return value, remaining

    @classmethod
    def dissect(cls, bstream, length=None):
        data, remaining = _split_prefix(bstream, cls._resolve_length(length))
        return cls(data), remaining


class Padding2(UINT):
    pass


class Padding3(BYTES):
    wire_size = 3


class STRING(BYTES):
    _id = 0xD0

    def __init__(self, value=bytearray()):
        #if isinstance(value, str):
        #    value = value.to_bytes(byteorder="little")
        super().__init__(value)

    @classmethod
    def dissect(cls, bstream):
        return cls(bstream), bytes()

    def __str__(self):
        return "".join(f"{chr(octet)}" for octet in self)

    def __repr__(self):
        return "STRING(" + "".join(f"{chr(octet)}" for octet in self) + ")"


class STRING2(str):
    _id = 0xD5

    def __new__(cls, value):
        raise NotImplementedError("STRING2 is currently not supported")


class STRINGN(str):
    _id = 0xD9

    def __new__(cls, value):
        raise NotImplementedError("STRINGN is currently not supported")


class SHORT_STRING(str):
    _id = 0xDA
    _max_len = 255

    def __new__(cls, value=""):
        if not isinstance(value, str):
            raise TypeError(f"CIP type requires an str, got {type(value).__name__}")
        size = str.__len__(value)
        if size > cls._max_len:
            raise ValueError(f"SHORT_STRING length {size} exceeds max [{cls._max_len}]")
        return super().__new__(cls, value)

    def __len__(self):
        return USINT.wire_size + str.__len__(self)

    def __bool__(self):
        return str.__len__(self) != 0

    def pack(self):
        data = self.encode("ascii")
        return USINT(len(data)).pack() + data

    @classmethod
    def unpack(cls, bstream):
        value, remaining = cls.unpack_prefix(bstream)
        _reject_trailing_bytes(remaining, cls)
        return value

    @classmethod
    def unpack_prefix(cls, bstream, *, length=None):
        str_len, remaining = USINT.unpack_prefix(bstream)
        size = USINT.wire_size + str_len
        if length is not None and length != size:
            raise ValueError(f"{cls.__name__}: expected length {size}, got {length}")
        data, remaining = _split_prefix(remaining, str_len)
        return cls(bytes(data).decode("latin-1")), remaining

    @classmethod
    def dissect(cls, bstream):
        return cls.unpack_prefix(bstream)

    def __repr__(self):
        return f"{self.__class__.__name__}('{self}')"


class STRINGI(ARRAY):
    """
    CIP STRINGI — array of STRINGI.Entry instances,
    each representing the same string in a different language/encoding
    """

    _id = 0xDE

    def __init__(self, items=None):
        super().__init__(STRINGI.Entry, items or [])

    class Entry(Packet):
        """
        CIP STRINGI.Entry structure of International string and its metadata
            - string type is defined in encoding
            - language is a 3 letter ISO 639-2/T language Id
            - encoding is a one byte integer which determines the CIP STRING family
            - charset is a two bytes ISO 8859 symbolic table identifier
        """

        def __init__(self, string:str="", language="eng", encoding:int= SHORT_STRING._id, charset: int=4):

            if len(language) != 3:
                raise ValueError(f"language code must be 3 chars, got '{language}'")

            if isinstance(string, str):
                if encoding == STRING._id:  # 0xD0
                    string = STRING(string)
                elif encoding == STRING2._id:  # 0xD5
                    string = STRING2(string)
                elif encoding == STRINGN._id:  # 0xD9
                    string = STRINGN(string)
                elif encoding == SHORT_STRING._id:  # 0xDA
                    string = SHORT_STRING(string)
                else:
                    raise TypeError(f"String encoding must be 0xD0, 0xD5, 0xD9 or 0xDA, got {encoding}")

            self.string = string
            if isinstance(language, str):
                language = BYTES(language)
            self.language = language
            if isinstance(encoding, int):
                encoding = USINT(encoding)
            self.encoding = encoding
            if isinstance(charset, int):
                charset = UINT(charset)
            self.charset = charset

        def pack(self):
            packed = self.language.pack()
            packed += self.encoding.pack()
            packed += self.charset.pack()
            string_data = self.string.pack()
            if self.encoding == STRING._id:
                packed += UINT(len(string_data)).pack()
            return packed + string_data

        @classmethod
        def unpack_prefix(cls, bstream, *, length=None):
            data, remaining = _split_prefix(bstream, length)
            language, data = BYTES.unpack_prefix(data, length=3)
            encoding, data = USINT.unpack_prefix(data)
            charset, data = UINT.unpack_prefix(data)

            if encoding == STRING._id:
                string_size, data = UINT.unpack_prefix(data)
                string, data = STRING.unpack_prefix(data, length=string_size)
            elif encoding == SHORT_STRING._id:
                string, data = SHORT_STRING.unpack_prefix(data)
            elif encoding in (STRING2._id, STRINGN._id):
                raise NotImplementedError(f"STRINGI encoding 0x{encoding:02X} is not supported")
            else:
                raise ValueError(f"Unknown string type 0x{encoding:02X} in STRINGI data")

            entry = cls(string, language, encoding, charset)
            if length is None:
                return entry, data
            _reject_trailing_bytes(data, cls)
            return entry, remaining

        @classmethod
        def dissect(cls, bstream):
            return cls.unpack_prefix(bstream)

        def __str__(self):
            return f" '{self.string}, '{self.language}', 0x{self.encoding:02X}, {self.charset}'"

        def __repr__(self):
            return f"{self.__class__.__name__}('{self.string}', '{self.language}', 0x{self.encoding:02X}, {self.charset})"

    def pack(self):
        packed = USINT(self.item_count).pack()
        return packed + super(STRINGI, self).pack()

    @classmethod
    def unpack_prefix(cls, bstream, *, length=None):
        data, remaining = _split_prefix(bstream, length)
        entry_count, data = USINT.unpack_prefix(data)
        value, data = super().unpack_prefix(data, dtype=cls.Entry, count=entry_count)
        if length is None:
            return value, data
        _reject_trailing_bytes(data, cls)
        return value, remaining

    @classmethod
    def dissect(cls, bstream):
        return cls.unpack_prefix(bstream)


_EPATH_EXPORTS = ('CIP_SEGMENT', 'LOGICAL_SEGMENT', 'CLASS_ID_SEGMENT', 'INSTANCE_ID_SEGMENT', 'ATTRIBUTE_ID_SEGMENT', 'MEMBER_ID_SEGMENT', 'CONNECTION_POINT_SEGMENT', 'ELECTRONIC_KEY_SEGMENT', 'ELECTRONIC_KEY_4', 'ELECTRONIC_KEY_5', 'EPATH', 'PackedEPATH', 'PaddedEPATH', 'RequestPath')


def __getattr__(name):
    if name in _EPATH_EXPORTS:
        from . import epath

        return getattr(epath, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
