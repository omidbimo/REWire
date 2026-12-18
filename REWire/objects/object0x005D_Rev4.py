from ..rw_packet import Field, Packet
from ..cip_types import *
from ..common    import Attribute, CIPClassAttributes, Revision, CIPServiceId
from ..rw_enum   import REnum
from .cip_object import *

class State(REnum):
    FACTORY_DEFAULT_CONFIGURATION = 0
    CONFIGURATION_IN_PROGRESS = 1
    CONFIGURED = 2
    INCOMPLETE_CONFIGURATION = 3


class Object0x005D_Services(CIPServiceId):
    BEGIN_CONFIG = 0x4B
    KICK_TIMER = 0x4C
    END_CONFIG = 0x4D
    OBJECT_CLEANUP = 0x4E


class ObjectAuthorization(Packet):
    _fields = (
        Field("number_of_entries", UINT, default=0),
        Field("object_code", UDINT, default=0),
        Field("service_code", USINT, default=0),
        Field("reserved", BYTE, default=0),
        Field("roles_required", DWORD, default=0),
        )


class Object0x005D(CIPObjectCommon):
    class_id = 0x5D
    revision = 4
    class_name = 'CIP Security Object'
    services = Object0x005D_Services

    _class_attributes = CIPClassAttributes

    _instance_attributes = (
        Attribute(1, 'state',                          USINT),
        Attribute(2, 'security_profiles',              WORD),
        Attribute(3, 'security_profiles_configured',   WORD),
        Attribute(4, 'object_authorization',           ObjectAuthorization)
        )

    def get_attributes_all(self, instance_id):
        gaa_attr_list = []
        if instance_id == 0:
            all_gga_attr_list = [1, 2, 6, 7]
        else:
            all_gga_attr_list = [1, 2]

        return super(Object0x005D, self).get_attributes_all(instance_id, all_gga_attr_list)

    def begin_config(self):
        self.client.cip_service(self.services.BEGIN_CONFIG, self.class_id, 1)

    def kick_timer(self):
        self.client.cip_service(self.services.KICK_TIMER, self.class_id, 1)

    def end_config(self):
        self.client.cip_service(self.services.END_CONFIG, self.class_id, 1)

    def object_cleanup(self):
        self.client.cip_service(self.services.OBJECT_CLEANUP, self.class_id, 1)
