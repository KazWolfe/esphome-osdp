import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import binary_sensor
from esphome.const import CONF_TYPE, DEVICE_CLASS_PROBLEM, DEVICE_CLASS_TAMPER

from .. import CONF_OSDP_ID, OSDPReader

DEPENDENCIES = ["osdp"]

CONF_TYPE_ONLINE = "online"
CONF_TYPE_SECURE_CHANNEL = "secure_channel"
CONF_TYPE_TAMPER = "tamper"
CONF_TYPE_POWER = "power"

TYPES = {
    CONF_TYPE_ONLINE: "add_online_binary_sensor",
    CONF_TYPE_SECURE_CHANNEL: "add_secure_channel_binary_sensor",
    CONF_TYPE_TAMPER: "add_tamper_binary_sensor",
    CONF_TYPE_POWER: "add_power_binary_sensor",
}

DEVICE_CLASSES = {
    CONF_TYPE_ONLINE: "connectivity",
    CONF_TYPE_SECURE_CHANNEL: "safety",
    CONF_TYPE_TAMPER: DEVICE_CLASS_TAMPER,
    CONF_TYPE_POWER: DEVICE_CLASS_PROBLEM,
}


def _default_device_class(config):
    if CONF_TYPE in config:
        config = dict(config)
        config.setdefault("device_class", DEVICE_CLASSES[config[CONF_TYPE]])
    return config


CONFIG_SCHEMA = cv.All(
    binary_sensor.binary_sensor_schema().extend(
        {
            cv.Required(CONF_OSDP_ID): cv.use_id(OSDPReader),
            cv.Required(CONF_TYPE): cv.one_of(*TYPES, lower=True),
        }
    ),
    _default_device_class,
)


async def to_code(config):
    var = await binary_sensor.new_binary_sensor(config)
    reader = await cg.get_variable(config[CONF_OSDP_ID])
    setter = TYPES[config[CONF_TYPE]]
    cg.add(getattr(reader, setter)(var))
