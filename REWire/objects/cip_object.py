import sys
from types import SimpleNamespace

import logging
logging.basicConfig(level=logging.INFO,
    format='%(asctime)s - %(name)s.%(levelname)-8s %(message)s')
logger = logging.getLogger(__name__)

from ..cip_types import BYTES
from ..common import CIPServiceId


__all__ = [
    'CIPObjectCommon',
    ]

class CIPObjectCommon:
    __slots__ = ("client", "class_attr", "instance_attr")
    _class_attributes = ()
    _instance_attributes = ()

    def __init__(self, client):
        self.client = client
        self.class_attr = SimpleNamespace(**{
            attr.name: attr.dtype() for attr in self._class_attributes if attr.dtype is not None
        })
        self.instance_attr = SimpleNamespace(**{
            attr.name: attr.dtype() for attr in self._instance_attributes if attr.dtype is not None
        })

    def get_attr_type(self, instance_id, attribute_id):
        attributes = self._class_attributes if instance_id == 0 else self._instance_attributes
        return next((attr.dtype for attr in attributes if attr.id == attribute_id), None)

    def get_attribute_single(self, instance_id, attribute_id):
        # Retrieving attribute's data type from type dictionary
        rsp_dt = self.get_attr_type(instance_id, attribute_id)

        if rsp_dt is None:
            logger.warning('Unable to find the data type of class:0x{:X}, instance:{}, attribute:{}'.format(
                self.class_id, instance_id, attribute_id))

        rsp = self.client.cip_service(CIPServiceId.GET_ATTRIBUTE_SINGLE,
                self.class_id, instance_id, attribute_id, rsp_dt=rsp_dt)

        return rsp

    def set_attribute_single(self, instance_id, attribute_id, data):
        rsp = self.client.cip_service(CIPServiceId.SET_ATTRIBUTE_SINGLE,
                self.class_id, instance_id, attribute_id, data=data)


    def get_attributes_all(self, instance_id, gaa_attr_id_list, *, required_count=0):
        values = {}
        remaining = self.client.get_attributes_all(class_id=self.class_id, instance_id=instance_id)

        for index, attribute_id in enumerate(gaa_attr_id_list):
            if not remaining:
                if index < required_count:
                    raise ValueError(f"Get_Attributes_All response is missing attribute {attribute_id}")
                break

            dtype = self.get_attr_type(instance_id, attribute_id)
            unpack_prefix = getattr(dtype, "unpack_prefix", None)
            if unpack_prefix is None:
                raise NotImplementedError(f"No decoder for Get_Attributes_All attribute {attribute_id}")

            if index + 1 < len(gaa_attr_id_list) and issubclass(dtype, BYTES) and dtype.wire_size is None:
                raise NotImplementedError(f"No response field boundary for Get_Attributes_All attribute {attribute_id}")

            try:
                values[attribute_id], remaining = unpack_prefix(remaining)
            except ValueError as exc:
                raise ValueError(f"Invalid Get_Attributes_All attribute {attribute_id}: {exc}") from exc

        if remaining:
            raise ValueError(f"Unexpected {len(remaining)} trailing bytes in Get_Attributes_All response")
        return values


class CIPObjectFactory:

    def __new__(cls, client, class_id, revision=None):
        class_name = f"Object0x{class_id:04X}" # Class names should startin with big capitals
        module_name = f"object0x{class_id:04X}"
        if revision is not None:
            module_name += f"_Rev{revision}"
            logger.debug(f"Creating an instance of: {class_name} revision{revision}")
        else:
            logger.debug(f"Creating an instance of: {class_name}")

        try:
            # package.__init__ has already registered all revisions of the object modules inside the sys.modules
            module = sys.modules[f"{__package__}.{module_name}"]
            return getattr(module, class_name)(client)
        except Exception as err:
            print(err)
            raise NotImplementedError(f"No Implementations for {class_name} was found!")
