"""HASS discovery must announce every device, even when a device type's
metadata has no `capabilities` (deviceTypes 148/151/152/224 in model_info).

Before the fix, `metadata.capabilities.dynamic` raised AttributeError on such a
device, which aborted discovery for the WHOLE mesh: no entity configs and no
availability were published, so every light went unavailable in HA.
"""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio

from cync_lan import mqtt_client as m
from cync_lan.devices import CyncDevice
from cync_lan.metadata.model_info import DeviceClassification, device_type_map


class _Server:
    def __init__(self, devices):
        self.node_devices = {d.id: d for d in devices}


def _dev(dev_id, dev_type):
    return CyncDevice(
        dev_id=dev_id,
        dev_type=dev_type,
        name=f"dev{dev_id}",
        mac="AA:BB:CC:DD:EE:%02X" % dev_id,
        wifi_mac="AA:BB:CC:DD:EE:%02X" % dev_id,
        home_id=123,
        entities={},  # as utils.py builds it for a single-endpoint device
    )


@pytest_asyncio.fixture
async def client():
    m.MQTTClient._instance = None
    m.g.env = SimpleNamespace(app_mitm_logging=False)
    c = m.MQTTClient()
    c._connected = True
    c.create_bridge_device = AsyncMock(return_value=True)
    c.republish_mitm_buttons = AsyncMock()
    c.published = []

    async def pj(topic, conf, **kw):
        c.published.append((topic, conf))
        return True

    c.publish_json_msg = pj
    c.publish = AsyncMock(return_value=True)

    class _Raw:
        async def publish(self, topic, payload=b"", **kw):
            if payload:
                c.published.append((topic, json.loads(payload)))

    c.client = _Raw()
    return c


def _no_capability_types():
    return sorted(
        t for t, info in device_type_map.items()
        if info.supported and info.capabilities is None
        and info.type in (DeviceClassification.LIGHT, DeviceClassification.SWITCH)
    )


def test_fixture_types_exist():
    # Guards the test below against silently testing nothing.
    assert _no_capability_types(), "expected light/switch types with capabilities=None"


@pytest.mark.parametrize("bad_type", _no_capability_types())
async def test_device_without_capabilities_does_not_abort_discovery(client, bad_type):
    good = _dev(1, 5)  # Tunable White A19, has capabilities
    bad = _dev(2, bad_type)
    after = _dev(3, 5)
    m.g.ncync_server = _Server([good, bad, after])

    ret = await client.homeassistant_discovery()

    assert ret is True
    uids = {conf.get("unique_id") for _, conf in client.published}
    for d in (good, bad, after):
        assert f"123_{d.id}" in uids, (d.id, uids)


async def test_one_broken_device_does_not_abort_the_rest(client):
    broken = _dev(2, 5)
    broken._mac = None  # anything that raises while building one device's config
    m.g.ncync_server = _Server([_dev(1, 5), broken, _dev(3, 5)])

    ret = await client.homeassistant_discovery()

    uids = {conf.get("unique_id") for _, conf in client.published}
    assert {"123_1", "123_3"} <= uids
    assert ret is False  # the skipped device is still reported as a failed discovery


async def test_discovery_does_not_publish_empty_delete_payload(client):
    """Issue #59: publishing b'' to a discovery config topic deletes HA's entity registry
    entry, wiping out any user-renamed entity_ids on every restart / HA birth."""
    raw_calls = []

    class _Recorder:
        async def publish(self, topic, payload=b"", **kw):
            raw_calls.append((topic, payload))

    client.client = _Recorder()
    m.g.ncync_server = _Server([_dev(1, 5), _dev(2, 170)])

    ret = await client.homeassistant_discovery()

    assert ret is True
    assert len(raw_calls) == 2
    for topic, payload in raw_calls:
        assert topic.endswith("/config")
        assert payload != b""
        assert json.loads(payload)["unique_id"] in {"123_1", "123_2"}
