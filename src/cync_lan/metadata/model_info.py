from enum import StrEnum
from typing import Annotated, List, Optional, Union

from pydantic import Field
from pydantic.dataclasses import dataclass

MULTI_ENDPOINT_TYPES = [67]
# Wired switches that announce on/off only through a relayed 0xEA note, and only when it changes. The mesh never lists them
# with a usable status, so their state comes from that note alone (unless they are set to control smart bulbs).
NOTE_STATE_TYPES = (52,)


class DeviceClassification(StrEnum):
    LIGHT = "light"
    SWITCH = "switch"
    THERMOSTAT = "thermostat"
    BRIDGE = "bridge"
    UNKNOWN = "unknown"
    SENSOR = "sensor"


@dataclass
class LightCapabilities:
    power: bool = True
    dimmable: bool = True
    tunable_white: bool = False
    dynamic: bool = False
    color: bool = False
    colour: Annotated[bool, Field(alias="color")] = False


@dataclass
class SwitchCapabilities(LightCapabilities):
    # NOTE: `dimmable` deliberately keeps the inherited default (True). Switches are exposed to Home
    # Assistant as lights (so a wired switch controls its whole group in sync), so brightness applies.
    fan: bool = False
    plug: bool = False
    motion: bool = False


@dataclass
class DeviceProtocol:
    BTLE: bool = True
    TCP: bool = False
    MATTER: bool = False


@dataclass
class OpcodeFamily:
    """Identifies which binary opcode family a device uses for control commands.

    Older GE/C-by-GE XLink Wi-Fi-direct devices (e.g. C by GE Sol, type 80) use a
    different opcode set for brightness (0xD2) and CCT (0xE2) than the newer Cync mesh
    devices which use 0xF0 for both.  All other fields on DeviceTypeInfo are transport or
    aesthetic; this one drives the binary packet structure.
    """

    sol_lamp: bool = False


@dataclass
class LightCharacteristics:
    min_kelvin: Optional[Annotated[int, Field(ge=2000, le=7000)]] = None
    max_kelvin: Optional[Annotated[int, Field(ge=2000, le=7000)]] = None
    lumens: Optional[Annotated[int, Field(ge=10)]] = None
    cri: Optional[Annotated[int, Field(ge=5, le=100)]] = None
    wattage: Optional[Annotated[float, Field(ge=0.01, le=5000.0)]] = None
    min_power: Optional[Annotated[float, Field(ge=0.0, le=5000.0)]] = None
    standby_power: Optional[Annotated[float, Field(ge=0.0, le=500.0)]] = None
    reveal: bool = False



@dataclass
class DeviceTypeInfo:
    type: DeviceClassification = Field(default=DeviceClassification.UNKNOWN)
    model_name: Optional[str] = "Unknown Device, See repo issue tracker"
    model_id: Optional[str] = None
    protocol: DeviceProtocol = Field(default_factory=DeviceProtocol)
    opcodes: OpcodeFamily = Field(default_factory=OpcodeFamily)
    capabilities: Union[LightCapabilities, SwitchCapabilities, None] = None
    characteristics: Optional[LightCharacteristics] = None
    supported: bool = Field(
        default=True, description="Whether this device type is supported"
    )
    notes: Optional[List[str]] = None
    confirmed_by: Optional[str] = None

    @property
    def model_string(self) -> str:
        """Model name plus whatever identifying details we know: 'Name [ID 760 lum 2000-7000K 90 CRI 14W]'."""
        parts: List[str] = []
        if self.model_id:
            parts.append(self.model_id)
        ch = self.characteristics
        if self.type == DeviceClassification.LIGHT and ch:
            if ch.lumens:
                parts.append(f"{ch.lumens} lum")
            if ch.min_kelvin:
                if ch.max_kelvin and ch.max_kelvin != ch.min_kelvin:
                    parts.append(f"{ch.min_kelvin}-{ch.max_kelvin}K")
                else:
                    parts.append(f"{ch.min_kelvin}K")
            if ch.cri:
                parts.append(f"{ch.cri} CRI")
            if ch.wattage:
                parts.append(f"{ch.wattage:g}W")
        if not parts:
            return self.model_name
        return f"{self.model_name} [{' '.join(parts)}]"


"""Maps a device type ID to its corresponding DeviceTypeInfo."""
device_type_map = {
    5: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White A19 Bulb",
        model_id=None,
        characteristics=LightCharacteristics(lumens=800, wattage=9.5),
        capabilities=LightCapabilities(tunable_white=True),
    ),
    6: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        model_id=None,
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    7: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        model_id=None,
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    8: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        model_id=None,
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    9: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Soft White A19 Bulb",
        model_id=None,
        capabilities=LightCapabilities(),
        characteristics=LightCharacteristics(lumens=800, min_kelvin=2700, wattage=9.5),
    ),
    10: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        model_id=None,
        capabilities=LightCapabilities(tunable_white=True),
    ),
    11: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        model_id=None,
        capabilities=LightCapabilities(tunable_white=True),
    ),
    14: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        model_id=None,
        capabilities=LightCapabilities(tunable_white=True),
    ),
    15: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        model_id=None,
        capabilities=LightCapabilities(tunable_white=True),
    ),
    17: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="White Dimmable A19 Bulb (BTLE only)",
        model_id="CLED199L2",
        capabilities=LightCapabilities(),
        characteristics=LightCharacteristics(min_kelvin=2700, lumens=760, wattage=9.5),
    ),
    18: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="White Dimmable A19 Bulb (BTLE only)",
        model_id="CLED199L2",
        capabilities=LightCapabilities(),
        characteristics=LightCharacteristics(min_kelvin=2700, lumens=760, wattage=9.5),
    ),
    19: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        protocol=DeviceProtocol(TCP=True),
        model_name="Tunable White A19 Bulb",
        capabilities=LightCapabilities(tunable_white=True),
        characteristics=LightCharacteristics(wattage=9.5)
    ),
    20: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        model_id=None,
        capabilities=LightCapabilities(tunable_white=True),
    ),
    21: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="C by GE Full Color A19 Bulb (BTLE only)",
        model_id="CLEDA1911C2",
        characteristics=LightCharacteristics(lumens=760, wattage=9.5),
        capabilities=LightCapabilities(color=True, tunable_white=True),
    ),
    22: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="C by GE Full Color BR30 Bulb (BTLE only)",
        model_id="CLEDR3010C2",
        characteristics=LightCharacteristics(lumens=700, wattage=9.5),
        capabilities=LightCapabilities(color=True, tunable_white=True),
    ),
    23: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        capabilities=LightCapabilities(color=True, tunable_white=True),
    ),
    25: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        model_id=None,
        capabilities=LightCapabilities(tunable_white=True),
    ),
    26: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="C by GE Tunable White BR30 Bulb (BTLE only)",
        model_id="CLEDR309S2",
        characteristics=LightCharacteristics(
            lumens=800, min_kelvin=2000, max_kelvin=7000, wattage=9.5
        ),
        capabilities=LightCapabilities(tunable_white=True),
    ),
    28: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        model_id=None,
        capabilities=LightCapabilities(tunable_white=True),
    ),
    29: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        model_id=None,
        capabilities=LightCapabilities(tunable_white=True),
    ),
    30: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="C by GE Full Color A19 Bulb (BTLE only)",
        model_id="CLEDA1911C2",
        characteristics=LightCharacteristics(lumens=760, wattage=9.5),
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(color=True, tunable_white=True),
    ),
    31: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="C by GE Full Color A19 Bulb (BTLE only)",
        model_id="CLEDA1911C2",
        characteristics=LightCharacteristics(lumens=800, wattage=9.5),
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(color=True, tunable_white=True),
    ),
    32: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        capabilities=LightCapabilities(color=True, tunable_white=True),
    ),
    33: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        capabilities=LightCapabilities(color=True, tunable_white=True),
    ),
    34: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        capabilities=LightCapabilities(color=True, tunable_white=True),
    ),
    35: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        capabilities=LightCapabilities(color=True, tunable_white=True),
    ),
    37: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Dimmer Switch with Motion and Ambient Light",
        model_id="CSWDMOCBWF1",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True, motion=True),
    ),
    39: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Paddle Switch",
        model_id="CSWONBLPWF1",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True),
    ),
    40: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Paddle Switch",
        model_id="CSWONBLTWF1",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True),
    ),
    41: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Reveal HD+ Full Color Under Cabinet Light - 12 Inch",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(color=True, tunable_white=True),
        characteristics=LightCharacteristics(wattage=13.0, lumens=750),
    ),
    42: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Reveal HD+ Full Color Under Cabinet Light - 18 Inch",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(color=True, tunable_white=True),
        characteristics=LightCharacteristics(wattage=19.0, lumens=1150),
    ),
    43: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Reveal HD+ Full Color Under Cabinet Light - 24 Inch",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(color=True, tunable_white=True),
        characteristics=LightCharacteristics(wattage=24.0, lumens=1500),
    ),
    46: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name='Reveal Full Color 4" Recessed Downlight',
        model_id="CFIXRSCR4CRVD",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(color=True, tunable_white=True),
        characteristics=LightCharacteristics(wattage=13.0)
    ),
    47: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name='Reveal Full Color 6" Recessed Downlight',
        model_id="CFIXRSCR6CRVD",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(color=True, tunable_white=True),
        characteristics=LightCharacteristics(wattage=16.0)
    ),
    48: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="C by GE (C Start Smart) Paddle Switch",
        model_id="CSWDMBLBWF1",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True),
    ),
    49: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="C by GE (C Start Smart) Dimmer Switch with Motion and Ambient Light",
        model_id="CSWDMOCBWF1",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True, motion=True),
    ),
    51: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Switch",
        model_id=None,
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True),
    ),
    52: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Toggle Switch",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True),
    ),
    53: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Toggle Switch",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True),
    ),
    55: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Dimmer Switch - No Neutral",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True),
    ),
    56: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Dimmable Motion Light Switch",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True, motion=True),
    ),
    57: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Paddle Switch - No Neutral",
        model_id="CSWONBLPWF1NN",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True),
    ),
    58: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Switch - No Neutral",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True),
    ),
    59: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Switch",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True),
    ),
    64: DeviceTypeInfo(
        type=DeviceClassification.SWITCH,
        model_name="Indoor Plug",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(plug=True),
    ),
    65: DeviceTypeInfo(
        type=DeviceClassification.SWITCH,
        model_name="Indoor Plug (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(plug=True),
    ),
    66: DeviceTypeInfo(
        type=DeviceClassification.SWITCH,
        model_name="Indoor Plug (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(plug=True),
    ),
    67: DeviceTypeInfo(
        type=DeviceClassification.SWITCH,
        model_name="Outdoor Plug - Dual Outlet",
        model_id="CPLGOD2BLG1",
        protocol=DeviceProtocol(TCP=True, MATTER=True),
        capabilities=SwitchCapabilities(plug=True),
        notes=[
            "when reading the 0x83 internal state, bri byte is the bitmask, use -> & (1 << (sub_id - 1))",
            "temp can sometimes be 255, unknown what it means",
            "power byte is 1 if either outlet on, 0 if either off",
            "sending a command is easy, has a dedicated byte for sub-id directly after the device-id byte",
        ],
    ),
    68: DeviceTypeInfo(
        type=DeviceClassification.SWITCH,
        model_name="Indoor Plug",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(plug=True),
    ),
    71: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Dynamic Effects Premium Thin Light Strip",
        model_id="CSTR16CDID",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
        characteristics=LightCharacteristics(wattage=24.0)
    ),
    72: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Dynamic Effects Premium Light Strip",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
        characteristics=LightCharacteristics(
            lumens=1600, min_kelvin=2000, max_kelvin=7000, cri=80, wattage=24.0
        ),
    ),
    75: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Dynamic Effects 24' Cafe` Lights",
        model_id="CCF24CDOD",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True, dynamic=True),
        characteristics=LightCharacteristics(
            lumens=130, min_kelvin=2000, max_kelvin=7000, wattage=6.5
        ),
    ),
    76: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Dynamic Effects 48' Cafe` Lights",
        model_id="CCF48CDOD",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True, dynamic=True),
        characteristics=LightCharacteristics(
            lumens=130, min_kelvin=2000, max_kelvin=7000, wattage=10.0
        ),
    ),
    80: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="C by GE Sol / XLink Tunable White",
        protocol=DeviceProtocol(TCP=True),
        opcodes=OpcodeFamily(sol_lamp=True),
        capabilities=LightCapabilities(tunable_white=True),
        characteristics=LightCharacteristics(lumens=550, wattage=25.0, cri=80, min_kelvin=2000, max_kelvin=6500)
    ),
    81: DeviceTypeInfo(
        type=DeviceClassification.SWITCH,
        model_name="Fan Controller",
        model_id="CSWFSBLBWF1/ST-1P",
        protocol=DeviceProtocol(TCP=True),
        capabilities=SwitchCapabilities(fan=True),
    ),
    82: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        capabilities=LightCapabilities(tunable_white=True),
    ),
    83: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        capabilities=LightCapabilities(tunable_white=True),
    ),
    85: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        capabilities=LightCapabilities(tunable_white=True),
    ),
    96: DeviceTypeInfo(
        type=DeviceClassification.SENSOR,
        model_name="Wire-Free Motion Sensor",
        protocol=DeviceProtocol(TCP=False), # BTLE only
        capabilities=SwitchCapabilities(motion=True),
    ),
    107: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Reveal HD+ Bulb",
        model_id="CLEDA199CDRV",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
        characteristics=LightCharacteristics(wattage=9.5)
    ),
    113: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Wire-Free Dimmer with White Temperature Switch (BTLE only)",
        capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True),
        supported=False,
    ),
    125: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Dimmer Switch",
        model_id="CSWDMBLBWF1",
        protocol=DeviceProtocol(TCP=True, MATTER=True),
        capabilities=LightCapabilities(color=True, tunable_white=True),
    ),
    # 125: DeviceTypeInfo(
    #     type=DeviceClassification.SWITCH,
    #     model_name="Paddle Switch",
    #     model_id="CSWDMBLBWF1",
    #     protocol=DeviceProtocol(TCP=True, MATTER=True),
    #     capabilities=SwitchCapabilities(dimmable=True, color=True, tunable_white=True),
    # ),
    127: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Dynamic Effects Outdoor Smart Eave Lights",
        model_id="CEV100CDOD",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(color=True, tunable_white=True, dynamic=True),
        characteristics=LightCharacteristics(min_kelvin=2000, max_kelvin=7000),
        confirmed_by="nathandlawrence-bot",
    ),
    128: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Dimmable A19 Bulb",
        model_id="CLEDA199LD1",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(),
        characteristics=LightCharacteristics(lumens=800, cri=90, min_kelvin=2700, wattage=9.5),
    ),
    129: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True),
    ),
    130: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True),
    ),
    131: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color A19 Bulb",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
        characteristics=LightCharacteristics(wattage=9.5),
    ),
    132: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    133: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color LED Light Strip Controller",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
        characteristics=LightCharacteristics(wattage=12.0),
    ),
    135: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True),
    ),
    136: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True),
    ),
    137: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color A19 Bulb",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
        characteristics=LightCharacteristics(wattage=9.5)
    ),
    138: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color BR30 Floodlight",
        characteristics=LightCharacteristics(
            lumens=750, min_kelvin=2000, max_kelvin=7000, cri=90, wattage=9.5
        ),
        model_id="CLEDR309CD1",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    139: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    140: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Outdoor PAR38 Floodlight",
        characteristics=LightCharacteristics(lumens=1300, cri=90, wattage=15.0, min_kelvin=2200, max_kelvin=6500),
        model_id="CLEDP3815CD1",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),

    ),
    141: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    142: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    143: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    144: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True),
    ),
    145: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Tunable White Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True),
    ),
    146: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Edison ST19 Bulb",
        characteristics=LightCharacteristics(lumens=500, wattage=6.5),
        model_id="CLEDST196CDGS",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    147: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Edison G25 Bulb",
        characteristics=LightCharacteristics(lumens=500, wattage=6.5),
        model_id="CLEDG256CDGS",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    148: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="White Edison ST19 Bulb",
        protocol=DeviceProtocol(TCP=True),
        characteristics=LightCharacteristics(min_kelvin=2700, wattage=6.5),
    ),
    151: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Soft White Decorative Candle Light",
        model_id="CLEDBM6LDGF",
        protocol=DeviceProtocol(TCP=True),
        characteristics=LightCharacteristics(lumens=500, min_kelvin=2700, cri=90, wattage=6.0),
    ),
    152: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Reveal HD+ White A19 Bulb",
        protocol=DeviceProtocol(TCP=True),
        characteristics=LightCharacteristics(min_kelvin=2700, wattage=9.5),
    ),
    153: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    154: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        protocol=DeviceProtocol(TCP=True),
        model_name="Full Color Light (Unknown)",
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    155: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Dynamic Effects E26 Bulb",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(dimmable=True, color=True, tunable_white=True, dynamic=True),
    ),
    156: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        protocol=DeviceProtocol(TCP=True),
        model_name="Full Color Light (Unknown)",
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    158: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    159: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    160: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    161: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    162: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    163: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    164: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        protocol=DeviceProtocol(TCP=True),
        model_name="Full Color Light (Unknown)",
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    165: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color Light (Unknown)",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    169: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        characteristics=LightCharacteristics(lumens=760, cri=90, min_kelvin=2000, max_kelvin=7000, wattage=14.0),
        model_id="CFIXCNLR4CRVD",
        model_name="Reveal HD+ Full Color 4 Inch Wafer Downlight",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(tunable_white=True, color=True),
    ),
    170: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name='Reveal HD+ Full Color 6 Inch Wafer Downlight',
        model_id="CFIXCNLR6CRVD",
        protocol=DeviceProtocol(TCP=True),
        capabilities=LightCapabilities(dimmable=True, color=True, tunable_white=True),
        characteristics=LightCharacteristics(reveal=True, lumens=1000, cri=95, wattage=16, min_kelvin=2000, max_kelvin=7000),
        confirmed_by="baudneo",
    ),
    171: DeviceTypeInfo(
        type=DeviceClassification.LIGHT,
        model_name="Full Color A19 Bulb (Matter)",
        model_id="CLEDA199CD1MS",
        protocol=DeviceProtocol(TCP=True, MATTER=True),
        capabilities=LightCapabilities(color=True, tunable_white=True),
        characteristics=LightCharacteristics(lumens=800, wattage=9.5, min_kelvin=2000, max_kelvin=7000),
        confirmed_by="nathandlawrence-bot",
    ),
    224: DeviceTypeInfo(
        type=DeviceClassification.THERMOSTAT,
        model_name="Thermostat",
        protocol=DeviceProtocol(TCP=True),
    ),
}


def effective_model_id(
    device_type: int, info: Optional[DeviceTypeInfo] = None
) -> str:
    """Return the stable Home Assistant / Powercalc `model_id` for a Cync device type.

    Uses the real SKU (`model_id`) when known, falling back to `cync_type_<device_type>`.
    """
    if info is None:
        info = device_type_map.get(device_type)
    if info and info.model_id and info.model_id.strip():
        return info.model_id.strip()
    return f"cync_type_{device_type}"
