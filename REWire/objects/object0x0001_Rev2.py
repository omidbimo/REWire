from ..rw_packet import Field, Packet
from ..cip_types import *
from ..common import Attribute, CIPClassAttributes, Revision, CIPServiceId
from .cip_object import *

class Object0x0001_Services(CIPServiceId):
    FLASH_LEDS = 0x4B
    CERTIFICATE_CHALLENGE = 0x4C


class Semaphore(Packet):
    _fields = (
        Field("vendor_number", UINT, default=0),
        Field("client_serial_number", UDINT, default=0),
        Field("millisecond_timer", ITIME, default=0),
        )


class ISO_639_2_lang(BYTES):
    wire_size = 3

    def __init__(self, value=b"eng"):
        super().__init__(value)


class Object0x0001(CIPObjectCommon):
    class_id = 0x01
    revision = 2
    class_name = "Identity Object"
    services = Object0x0001_Services
    _class_attributes = CIPClassAttributes

    _instance_attributes = (
        Attribute(1,  "vendor_id",                         UINT),
        Attribute(2,  "device_type",                       UINT),
        Attribute(3,  "product_code",                      UINT),
        Attribute(4,  "revision",                          Revision),
        Attribute(5,  "status",                            WORD),
        Attribute(6,  "serial_number",                     UDINT),
        Attribute(7,  "product_name",                      SHORT_STRING),
        Attribute(8,  "state",                             USINT),
        Attribute(9,  "configuration_consistency_value",   UINT),
        Attribute(10, "heartbeat_interval",                USINT),
        Attribute(11, "active_language",                   ISO_639_2_lang),
        Attribute(12, "supported_language_list",           ISO_639_2_lang),
        Attribute(13, "international_product_name",        STRINGI),
        Attribute(14, "semaphore",                         Semaphore),
        Attribute(15, "assigned_nname",                    STRINGI),
        Attribute(16, "assigned_description",              STRINGI),
        Attribute(17, "geographic_location",               STRINGI),
        Attribute(18, "modbus_identity_info",              BYTES),
        Attribute(19, "protection_mode",                   WORD),
        Attribute(20, "uptime",                            UDINT),
        Attribute(21, "catalog_number",                    SHORT_STRING),
        Attribute(22, "manufacture_date",                  DATE),
        Attribute(23, "hart_extended_identity_info",       BYTES),
        Attribute(24, "hart_status",                       BYTES),
        Attribute(25, "application_profiles",              BYTES),
        Attribute(26, "io-link_protocol_revision_id",      BYTES),
        Attribute(27, "io-link_functionid",                BYTES),
        Attribute(28, "io-link_serial_number",             BYTES),
        Attribute(29, "extended_io-link_identity_info",    BYTES),
        Attribute(30, "supported_language_list2",          BYTES),
        Attribute(31, "vendor_name",                       STRING),
        Attribute(32, "vendor_uri",                        STRING),
        Attribute(33, "configuration_counter",             DINT),
        Attribute(34, "configuration_date",                STIME),
        Attribute(35, "manufacture_serial_number",         SHORT_STRING),
        Attribute(36, "device_manual",                     BYTES),
        Attribute(37, "hardware_revision",                 UINT),
        Attribute(38, "supported_device_type_revisions",   BYTES),
        Attribute(39, "product_identity_certificate",      BYTES),
        Attribute(40, "io_link_hw_id_key",                 BYTES),
        )

    def get_attributes_all(self, instance_id):
        if instance_id == 0:
            class_attributes = (1, 2, 6, 7)
            return super().get_attributes_all(
                instance_id, class_attributes, required_count=len(class_attributes)
            )

        required = (1, 2, 3, 4, 5, 6, 7)
        extensions = (8, 9, 10, 11, 14, 19, 20, 21, 22, 33, 34, 37, 38)
        return super().get_attributes_all(
            instance_id, required + extensions, required_count=len(required)
        )

    def reset(self, instance_id=0, type=0):
        self.client.cip_service(self.services.RESET, self.class_id,
                instance_id=instance_id, data=USINT(type))

    def flash_leds(self, time):
        self.client.cip_service(self.services.FLASH_LEDS, self.class_id,
                instance_id=1, data=USINT(time))

