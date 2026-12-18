"""
  Copyright (c) 2004 Dug Song <dugsong@monkey.org>
  Copyright (c) 2026 Omid Kompani

  All rights reserved, all wrongs reversed.

  Redistribution and use in source and binary forms, with or without
  modification, are permitted provided that the following conditions
  are met:

  1. Redistributions of source code must retain the above copyright
     notice, this list of conditions and the following disclaimer.
  2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.
  3. The names of the authors and copyright holders may not be used to
     endorse or promote products derived from this software without
     specific prior written permission.

  THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
  INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
  AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
  THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
  EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
  PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS;
  OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
  WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
  OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
  ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
"""

import copy
from dataclasses import dataclass

__all__ = ["Field", "Packet"]


@dataclass(frozen=True)
class Field:
    name: str
    dtype: type
    default: object
    byte_order: str | None = None

    def __post_init__(self):
        if self.byte_order is not None:
            if self.byte_order not in ("little", "big"):
                raise ValueError(f"{self.name}: invalid byte order {self.byte_order!r}")
            if not getattr(self.dtype, "supports_byte_order", False):
                raise ValueError(f"{self.name}: {self.dtype.__name__} has no byte order")

    def coerce(self, value):
        return value if isinstance(value, self.dtype) else self.dtype(value)

    def options(self):
        return {} if self.byte_order is None else {"byte_order": self.byte_order}


def _split_prefix(data, length):
    """Return the requested byte prefix and the rest of the input.

    A length of None consumes the entire input. Raise ValueError if
    length is negative or exceeds the available bytes.
    """
    if length is None:
        return data, data[len(data):]
    if length < 0 or length > len(data):
        raise ValueError(f"Invalid wire length {length} for {len(data)} available bytes")
    return data[:length], data[length:]


def _reject_trailing_bytes(remaining, dtype):
    if remaining:
        raise ValueError(f"{dtype.__name__}: {len(remaining)} trailing bytes")


class MetaPacket(type):
    def __new__(cls, name, bases, dict):
        fields = dict.get("_fields")
        if fields is not None:
            fields = tuple(field if isinstance(field, Field) else
                           Field(field[0], type(field[1]), field[1]) for field in fields)
            names = tuple(field.name for field in fields)
            if len(set(names)) != len(names):
                raise TypeError(f"{name}: duplicate field names")
            dict["_fields"] = fields
            inherited = {field.name for base in bases for field in getattr(base, "_fields", ())}
            if "__slots__" not in dict:
                dict["__slots__"] = tuple(key for key in names if key not in inherited)
            sizes = [getattr(field.dtype, "wire_size", None) for field in fields]
            dict["wire_size"] = None if None in sizes else sum(sizes)
        return super().__new__(cls, name, bases, dict)


class Packet(metaclass=MetaPacket):
    __slots__ = ()
    _fields = ()

    def __init__(self, *args, **kwargs):
        if len(args) > len(self._fields):
            raise TypeError(f"{type(self).__name__}: too many positional arguments")
        for index, field in enumerate(self._fields):
            if index < len(args):
                if field.name in kwargs:
                    raise TypeError(f"Multiple values for {field.name!r}")
                value = args[index]
            elif field.name in kwargs:
                value = kwargs.pop(field.name)
            else:
                value = copy.deepcopy(field.default)
            setattr(self, field.name, field.coerce(value))
        if kwargs:
            raise TypeError(f"Unknown field {next(iter(kwargs))!r}")

    def pack(self):
        packed_fields = []
        for field in self._fields:
            value = field.coerce(getattr(self, field.name))
            if isinstance(value, (bytes, bytearray)) and not hasattr(value, "pack"):
                packed_fields.append(value)
            else:
                packed_fields.append(value.pack(**field.options()))
        return b"".join(packed_fields)

    @classmethod
    def dissect(cls, bstream):
        new_instance = cls()
        for field in cls._fields:
            decode = getattr(field.dtype, "unpack_prefix", None)
            if decode is None:
                decode = field.dtype.dissect
            value, bstream = decode(bstream, **field.options())
            setattr(new_instance, field.name, value)
        return new_instance, bstream

    @classmethod
    def unpack_prefix(cls, bstream, *, length=None):
        if length is None:
            return cls.dissect(bstream)
        data, remaining = _split_prefix(bstream, length)
        value, unused = cls.dissect(data)
        _reject_trailing_bytes(unused, cls)
        return value, remaining

    @classmethod
    def unpack(cls, bstream):
        value, remaining = cls.unpack_prefix(bstream)
        _reject_trailing_bytes(remaining, cls)
        return value

    def __len__(self):
        """Return the encoded byte count, including field prefixes and padding."""
        return len(self.pack())

    def __repr__(self):
        return "{}({})".format(self.__class__.__name__,
            ", ".join(str(getattr(self, field.name, None))
            for field in self._fields)
            )

    def __str__(self):
        return "{}(\n    {})".format(self.__class__.__name__,
            "\n    ".join(attr_name + "=" + str(getattr(self, field.name, None))
            for field in self._fields)
            )