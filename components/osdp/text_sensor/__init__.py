import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import text_sensor
from esphome.const import CONF_TYPE

from .. import CONF_OSDP_ID, OSDPReader

DEPENDENCIES = ["osdp"]

CONF_TYPE_FIRMWARE_VERSION = "firmware_version"
CONF_TYPE_SERIAL_NUMBER = "serial_number"
CONF_TYPE_VENDOR_CODE = "vendor_code"
CONF_TYPE_MODEL = "model"
CONF_TYPE_VERSION = "version"

TYPES = {
    CONF_TYPE_FIRMWARE_VERSION: "add_firmware_version_text_sensor",
    CONF_TYPE_SERIAL_NUMBER: "add_serial_number_text_sensor",
    CONF_TYPE_VENDOR_CODE: "add_vendor_code_text_sensor",
    CONF_TYPE_MODEL: "add_model_text_sensor",
    CONF_TYPE_VERSION: "add_version_text_sensor",
}

CONFIG_SCHEMA = text_sensor.text_sensor_schema().extend(
    {
        cv.Required(CONF_OSDP_ID): cv.use_id(OSDPReader),
        cv.Required(CONF_TYPE): cv.one_of(*TYPES, lower=True),
    }
)


async def to_code(config):
    var = await text_sensor.new_text_sensor(config)
    reader = await cg.get_variable(config[CONF_OSDP_ID])
    setter = TYPES[config[CONF_TYPE]]
    cg.add(getattr(reader, setter)(var))
