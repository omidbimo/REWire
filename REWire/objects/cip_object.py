import sys
from types import SimpleNamespace

import logging
logging.basicConfig(level=logging.INFO,
    format='%(asctime)s - %(name)s.%(levelname)-8s %(message)s')
logger = logging.getLogger(__name__)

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


    def get_attributes_all(self, instance_id, gaa_attr_id_list: list):
        gaa_dict = {}
        gaa = self.client.get_attributes_all(class_id=self.class_id, instance_id=instance_id)

        for attribute_id in gaa_attr_id_list:
            if len(gaa) == 0:
                break
            attr_dt = self.get_attr_type(instance_id, attribute_id)
            val, gaa = attr_dt.unpack_prefix(gaa)
            gaa_dict.update({attribute_id: val})

        if len(gaa) != 0:
            raise Exception("Unexpected {} bytes excess data in the get_attributes_all response.".format(len(gaa)))
        return gaa_dict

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
