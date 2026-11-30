"""Tests for Powercalc custom profile generation, MQTT model_id, CLI, and exporter endpoint."""

import io
import json
import uuid
import zipfile
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from cync_lan import exporter, powercalc
from cync_lan import mqtt_client as m
from cync_lan.metadata import model_info as mi

# ---- effective_model_id & model_info cleanup ----


def test_effective_model_id_uses_sku_when_known():
    assert mi.effective_model_id(170) == "CFIXCNLR6CRVD"
    assert mi.effective_model_id(39) == "CSWONBLPWF1"


def test_effective_model_id_falls_back_to_cync_type():
    assert mi.effective_model_id(41) == "cync_type_41"
    assert mi.effective_model_id(999) == "cync_type_999"


def test_type_39_model_id_has_no_leading_space():
    assert mi.device_type_map[39].model_id == "CSWONBLPWF1"


# ---- MQTT discovery emits model_id ----


def _make_node(dev_type: int, name: str = "Lamp", dev_id: int = 7, home_id: int = 100):
    info = mi.device_type_map.get(dev_type)
    return SimpleNamespace(
        id=dev_id,
        home_id=home_id,
        hass_id=f"{home_id}-{dev_id}",
        name=name,
        type=dev_type,
        version=10510,
        mac="AA:BB:CC:DD:EE:FF",
        wifi_mac="11:22:33:44:55:66",
        bt_only=False,
        metadata=info,
        has_multi_entities=False,
        entities={},
        is_light=bool(info and info.type == mi.DeviceClassification.LIGHT),
        is_switch=bool(info and info.type == mi.DeviceClassification.SWITCH),
        supports_temperature=bool(info and info.capabilities and info.capabilities.tunable_white),
        supports_rgb=bool(info and info.capabilities and info.capabilities.color),
    )


def test_device_registry_includes_model_id_for_sku_and_fallback(monkeypatch):
    monkeypatch.setattr(m.g, "uuid", uuid.UUID("00000000-0000-0000-0000-000000000001"))
    client = object.__new__(m.MQTTClient)

    reg_sku = client._get_device_registry(_make_node(170))
    assert reg_sku["manufacturer"] == "Savant"
    assert reg_sku["model_id"] == "CFIXCNLR6CRVD"
    assert "Reveal HD+ Full Color 6 Inch Wafer Downlight" in reg_sku["model"]

    reg_fallback = client._get_device_registry(_make_node(41))
    assert reg_fallback["model_id"] == "cync_type_41"


async def test_homeassistant_discovery_publishes_model_id(monkeypatch):
    monkeypatch.setattr(m.g, "uuid", uuid.UUID("00000000-0000-0000-0000-000000000001"))
    node = _make_node(170, name="Kitchen Wafer")
    monkeypatch.setattr(m.g, "ncync_server", SimpleNamespace(node_devices={node.id: node}))

    client = object.__new__(m.MQTTClient)
    client._connected = True
    client.topic = "cync_lan"
    client.ha_topic = "homeassistant"
    client.create_bridge_device = AsyncMock(return_value=True)
    client.republish_mitm_buttons = AsyncMock()
    captured = []

    async def fake_publish_entity(dev, registry_struct, entity_uuid):
        captured.append((dev, registry_struct, entity_uuid))

    client._publish_entity = fake_publish_entity

    ok = await client.homeassistant_discovery()
    assert ok is True
    assert len(captured) == 1
    assert captured[0][1]["device"]["model_id"] == "CFIXCNLR6CRVD"


# ---- Powercalc profile generator ----


def test_build_profiles_covers_all_wattage_lights_with_valid_schema():
    files = powercalc.build_profiles()
    assert "savant/manufacturer.json" in files
    mfg = files["savant/manufacturer.json"]
    assert mfg["name"] == "Savant"
    assert "Cync" in mfg["aliases"]

    model_files = {k: v for k, v in files.items() if k.endswith("/model.json")}
    assert len(model_files) >= 30

    required_keys = {
        "name",
        "device_type",
        "calculation_strategy",
        "standby_power",
        "linear_config",
        "measure_method",
        "measure_device",
        "created_at",
    }
    covered_types = set()
    for rel_path, doc in model_files.items():
        assert required_keys.issubset(doc.keys()), rel_path
        assert doc["device_type"] == "light"
        assert doc["calculation_strategy"] == "linear"
        lc = doc["linear_config"]
        assert 0 < lc["min_power"] <= lc["max_power"]
        assert doc["standby_power"] >= 0
        folder = rel_path.split("/")[1]
        if folder.startswith("cync_type_"):
            covered_types.add(int(folder.removeprefix("cync_type_")))
        for alias in doc.get("aliases", []):
            assert alias != folder
            if alias.startswith("cync_type_"):
                covered_types.add(int(alias.removeprefix("cync_type_")))

    expected_types = {
        k
        for k, v in mi.device_type_map.items()
        if v.supported
        and v.type == mi.DeviceClassification.LIGHT
        and v.characteristics is not None
        and v.characteristics.wattage is not None
    }
    assert covered_types == expected_types


def test_build_profiles_deduplicates_shared_sku():
    files = powercalc.build_profiles()
    doc = files["savant/CLEDA1911C2/model.json"]
    assert doc["linear_config"]["max_power"] == 9.5
    for dev_type in (21, 30, 31):
        assert f"cync_type_{dev_type}" in doc["aliases"]


def test_build_profiles_splits_conflicting_wattage_on_shared_sku():
    custom_map = {
        1: mi.DeviceTypeInfo(
            type=mi.DeviceClassification.LIGHT,
            model_name="Bulb A",
            model_id="SHAREDSKU",
            characteristics=mi.LightCharacteristics(wattage=9.0),
        ),
        2: mi.DeviceTypeInfo(
            type=mi.DeviceClassification.LIGHT,
            model_name="Bulb B",
            model_id="SHAREDSKU",
            characteristics=mi.LightCharacteristics(wattage=15.0),
        ),
    }
    files = powercalc.build_profiles(custom_map)
    assert files["savant/SHAREDSKU/model.json"]["linear_config"]["max_power"] == 9.0
    assert files["savant/cync_type_2/model.json"]["linear_config"]["max_power"] == 15.0


def test_build_profiles_respects_per_model_min_and_standby_power():
    custom_map = {
        10: mi.DeviceTypeInfo(
            type=mi.DeviceClassification.LIGHT,
            model_name="Measured Bulb",
            model_id="MEASURED1",
            characteristics=mi.LightCharacteristics(
                wattage=12.0, min_power=0.8, standby_power=0.35
            ),
        )
    }
    files = powercalc.build_profiles(custom_map)
    doc = files["savant/MEASURED1/model.json"]
    assert doc["standby_power"] == 0.35
    assert doc["linear_config"] == {"min_power": 0.8, "max_power": 12.0}


def test_build_profiles_sanitizes_slash_in_model_id():
    custom_map = {
        81: mi.DeviceTypeInfo(
            type=mi.DeviceClassification.LIGHT,
            model_name="Slash Fixture",
            model_id="ABC/DEF",
            characteristics=mi.LightCharacteristics(wattage=10.0),
        )
    }
    files = powercalc.build_profiles(custom_map)
    assert "savant/ABC_DEF/model.json" in files
    assert "ABC/DEF" in files["savant/ABC_DEF/model.json"]["aliases"]


def test_build_profiles_filters_by_device_types():
    files = powercalc.build_profiles(device_types={170, 41})
    assert set(files.keys()) == {
        "savant/manufacturer.json",
        "savant/CFIXCNLR6CRVD/model.json",
        "savant/cync_type_41/model.json",
    }


def test_build_profiles_zip_is_valid_and_deterministic():
    z1 = powercalc.build_profiles_zip(device_types={170})
    z2 = powercalc.build_profiles_zip(device_types={170})
    assert z1 == z2

    with zipfile.ZipFile(io.BytesIO(z1)) as zf:
        names = set(zf.namelist())
        assert names == {
            "savant/manufacturer.json",
            "savant/CFIXCNLR6CRVD/model.json",
        }
        doc = json.loads(zf.read("savant/CFIXCNLR6CRVD/model.json"))
        assert doc["linear_config"]["max_power"] == 16.0


def test_write_profiles_idempotent_and_preserves_user_customized_profile(tmp_path):
    written, skipped = powercalc.write_profiles(tmp_path, device_types={170, 41})
    assert written == 3  # manufacturer.json + 2 model.json
    assert skipped == 0

    # Second run writes nothing
    written2, skipped2 = powercalc.write_profiles(tmp_path, device_types={170, 41})
    assert (written2, skipped2) == (0, 0)

    # Simulate a user replacing type 170 with their own watt-meter LUT profile
    user_file = tmp_path / "savant" / "CFIXCNLR6CRVD" / "model.json"
    user_payload = {"name": "My Measured Wafer", "calculation_strategy": "lut", "measure_device": "Shelly Plug"}
    user_file.write_text(json.dumps(user_payload), encoding="utf-8")

    # Sync with preserve_user_profiles=True must keep the user's file untouched
    written3, skipped3 = powercalc.write_profiles(tmp_path, device_types={170, 41})
    assert skipped3 == 1
    assert json.loads(user_file.read_text(encoding="utf-8")) == user_payload

    # Sync with preserve_user_profiles=False overwrites it
    written4, skipped4 = powercalc.write_profiles(
        tmp_path, device_types={170, 41}, preserve_user_profiles=False
    )
    assert written4 == 1
    assert skipped4 == 0
    assert json.loads(user_file.read_text(encoding="utf-8"))["calculation_strategy"] == "linear"


def test_cli_list_output_and_zip(tmp_path, capsys):
    assert powercalc.main(["--list"]) == 0
    out = capsys.readouterr().out
    assert "savant/CFIXCNLR6CRVD/model.json" in out

    out_dir = tmp_path / "profiles"
    assert powercalc.main(["--output", str(out_dir)]) == 0
    assert (out_dir / "savant" / "CFIXCNLR6CRVD" / "model.json").is_file()

    out_zip = tmp_path / "profiles.zip"
    assert powercalc.main(["--zip", str(out_zip)]) == 0
    with zipfile.ZipFile(out_zip) as zf:
        assert "savant/CFIXCNLR6CRVD/model.json" in zf.namelist()


# ---- Exporter endpoint ----


TOKEN = "pc-test-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setattr(exporter, "CYNC_HASS_APP", False)
    monkeypatch.setattr(exporter, "CYNC_EXPORT_TOKEN", TOKEN)
    return TestClient(exporter.app, base_url="http://10.0.0.5:23778", headers=AUTH)


def test_powercalc_zip_endpoint_requires_auth_and_blocks_cross_site(api):
    no_auth = TestClient(exporter.app, base_url="http://10.0.0.5:23778")
    assert no_auth.get("/api/powercalc/profiles.zip").status_code == 401
    r = api.get(
        "/api/powercalc/profiles.zip",
        headers={**AUTH, "Origin": "http://evil.example"},
    )
    assert r.status_code == 403


def test_powercalc_zip_endpoint_returns_archive_and_configured_only(api, monkeypatch):
    r = api.get("/api/powercalc/profiles.zip")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        assert "savant/CFIXCNLR6CRVD/model.json" in zf.namelist()
        assert "savant/cync_type_41/model.json" in zf.namelist()

    monkeypatch.setattr(
        exporter.g,
        "ncync_server",
        SimpleNamespace(node_devices={1: _make_node(170)}),
    )
    r_filtered = api.get("/api/powercalc/profiles.zip?configured_only=true")
    assert r_filtered.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r_filtered.content)) as zf:
        assert set(zf.namelist()) == {
            "savant/manufacturer.json",
            "savant/CFIXCNLR6CRVD/model.json",
        }
