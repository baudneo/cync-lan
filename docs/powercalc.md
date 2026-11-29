# Home Assistant Powercalc Profiles

`cync-lan` includes rated `wattage` metadata for supported Cync lights in [`src/cync_lan/metadata/model_info.py`](../src/cync_lan/metadata/model_info.py) and publishes a stable `model_id` in Home Assistant's MQTT Discovery device payload so [Powercalc](https://docs.powercalc.nl/) can auto-discover virtual power and energy sensors for your lights.

## How it works

1. **MQTT Discovery `model_id`:** Every Cync device registered in Home Assistant includes `"manufacturer": "Savant"` and `"model_id"` set to its SKU when known (e.g. `CFIXCNLR6CRVD`), falling back to `cync_type_<deviceType>` (e.g. `cync_type_41`) when no SKU is recorded yet.
2. **Custom Powercalc profiles:** Powercalc does not read wattage directly over MQTT; instead it matches Home Assistant's Device Registry against local profiles in `/config/powercalc/profiles/{manufacturer}/{model_id}/model.json` before checking its built-in library.
3. **Linear estimation:** Each generated `model.json` uses Powercalc's `linear` calculation strategy scaled by light brightness:
   - `max_power`: the light's rated `wattage`
   - `min_power`: per-model `min_power` if measured, otherwise 10% of `wattage`
   - `standby_power`: per-model `standby_power` if measured, otherwise `0.5` W

> [!NOTE]
> Generated profiles are estimates based on rated spec-sheet wattage rather than full color/brightness LUT measurements. If you measure a bulb with a smart plug, you can replace its `model.json` (and add LUT CSVs) — `cync-lan`'s startup sync will preserve any `model.json` you customize.

## Installing the profiles in Home Assistant

Pick whichever method fits your setup:

### Option 1: Download from the CyncLAN Web UI

1. Open the CyncLAN Export web UI (or Home Assistant Ingress panel).
2. Click **Download Powercalc Profiles (.zip)** (API endpoint: `GET /api/powercalc/profiles.zip`, or `?configured_only=true` for only the device types in your `cync_mesh.yaml`).
3. Extract the archive into your Home Assistant config directory under `/config/powercalc/profiles/` so the paths look like:
   ```text
   /config/powercalc/profiles/savant/manufacturer.json
   /config/powercalc/profiles/savant/CFIXCNLR6CRVD/model.json
   /config/powercalc/profiles/savant/cync_type_41/model.json
   ```
4. Restart Home Assistant (or run the `powercalc.update_library` action). Powercalc will discover your Cync lights automatically.

### Option 2: Auto-sync on startup (Docker / mounted HA config)

Mount your Home Assistant Powercalc profiles folder into the container and set:

```bash
CYNC_POWERCALC_PROFILES_DIR=/path/to/ha_config/powercalc/profiles
```

On startup, `cync-lan` writes or refreshes generated profiles in that directory while leaving any user-customized or LUT `model.json` files untouched.

### Option 3: CLI

```bash
# List all generated light profiles
python -m cync_lan.powercalc --list

# Write directly to a directory
python -m cync_lan.powercalc --output /path/to/ha_config/powercalc/profiles

# Write a ZIP archive (with optional custom defaults)
python -m cync_lan.powercalc --zip ./cync_lan_powercalc_profiles.zip --standby-power 0.4 --min-power-ratio 0.1
```

## Improving accuracy

- If you measure a device's real standby or minimum brightness wattage, you can set `standby_power` and `min_power` on its `LightCharacteristics` entry in [`src/cync_lan/metadata/model_info.py`](../src/cync_lan/metadata/model_info.py).
- For full color/brightness LUT measurements, follow the [Powercalc Measure Tool guide](https://docs.powercalc.nl/contributing/measure-tool/introduction/) and drop your LUT files into `/config/powercalc/profiles/savant/<model_id>/` (or contribute them upstream to `bramstroker/homeassistant-powercalc`).
