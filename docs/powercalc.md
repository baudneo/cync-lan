# Home Assistant Powercalc Profiles

`cync-lan` includes rated `wattage` metadata for supported Cync lights in [`src/cync_lan/metadata/model_info.py`](../src/cync_lan/metadata/model_info.py) and publishes a stable `model_id` in Home Assistant's MQTT Discovery device payload so [Powercalc](https://docs.powercalc.nl/) can auto-discover virtual power and energy sensors for your lights.

## How it works

1. **MQTT Discovery `model_id`:** Every Cync device registered in Home Assistant includes `"manufacturer": "Savant"` and `"model_id"` set to its SKU when known (e.g. `CFIXCNLR6CRVD`), falling back to `cync_type_<deviceType>` (e.g. `cync_type_41`) when no SKU is recorded yet.
2. **Custom Powercalc profiles:** Powercalc does not read wattage directly over MQTT; instead it matches Home Assistant's Device Registry (`manufacturer` + `model_id`) against local custom profiles on your Home Assistant host before checking its built-in library.
3. **Linear estimation:** Each generated `model.json` uses Powercalc's `linear` calculation strategy scaled by light brightness:
   - `max_power`: the light's rated `wattage`
   - `min_power`: per-model `min_power` if measured, otherwise 10% of `wattage`
   - `standby_power`: per-model `standby_power` if measured, otherwise `0.5` W

> [!NOTE]
> Generated profiles are **linear estimates** based on rated spec-sheet wattage. They work well for dimmable/white lights right away, while RGB/tunable-white lights can draw significantly less on saturated colors than full white. See [Measuring Proper LUT Curves](#measuring-proper-lut-curves-with-the-powercalc-measure-app) below to record exact power curves for your hardware.

---

## Adding the Power Profiles to Powercalc

### Prerequisites

1. [Powercalc](https://docs.powercalc.nl/) installed in Home Assistant (via HACS) and enabled under **Settings → Devices & Services → Powercalc**.
2. `cync-lan` running `0.0.8b3+` and connected to your MQTT broker so your Cync devices have been discovered with `model_id` populated.
   - You can verify a device's `model_id` in Home Assistant under **Settings → Devices & Services → MQTT → `<your light>` → Device info**.

### Step 1: Copy the profiles into Home Assistant

Pick whichever method fits your setup:

#### Option A: Download ZIP from the CyncLAN Web UI (easiest)

1. Open the CyncLAN Export web UI (`http://<host>:23778`, or the Home Assistant Ingress panel if running the HA App).
2. Click **Download Powercalc Profiles (.zip)** (this downloads from `GET /api/powercalc/profiles.zip`; you can also append `?configured_only=true` to include only device types in your `cync_mesh.yaml`).
3. Copy and extract the ZIP into your Home Assistant config directory under `/config/powercalc/profiles/` (via the Samba share, SSH/Terminal add-on, or Studio Code Server / File Editor).

   When extracted correctly, the folder layout looks like:

   ```text
   /config/
   └── powercalc/
       └── profiles/
           └── savant/
               ├── manufacturer.json
               ├── CFIXCNLR6CRVD/
               │   └── model.json
               ├── CLEDA199CD1MS/
               │   └── model.json
               └── cync_type_41/
                   └── model.json
   ```

   *(If you use an older Powercalc version that reads `/config/powercalc-custom-models/` or `/config/custom-powercalc-models/` instead of `/config/powercalc/profiles/`, check your Powercalc version/docs or set `custom_model_directory` in YAML accordingly.)*

#### Option B: Auto-sync on startup (Docker / mounted HA config)

Mount your Home Assistant Powercalc profiles folder into the `cync-lan` container and set:

```bash
CYNC_POWERCALC_PROFILES_DIR=/path/to/ha_config/powercalc/profiles
```

On startup, `cync-lan` creates or updates generated profiles in that directory while automatically preserving any `model.json` you replaced with your own measured LUT profile.

#### Option C: CLI

```bash
# List all generated light profiles
python -m cync_lan.powercalc --list

# Write directly to your HA Powercalc profiles directory
python -m cync_lan.powercalc --output /path/to/ha_config/powercalc/profiles

# Write a ZIP archive (with optional custom defaults)
python -m cync_lan.powercalc --zip ./cync_lan_powercalc_profiles.zip --standby-power 0.4 --min-power-ratio 0.1
```

### Step 2: Reload Powercalc and enable discovered sensors

1. Either **restart Home Assistant** or run the **`powercalc.update_library`** action under **Developer Tools → Actions**.
2. Go to **Settings → Devices & Services → Powercalc**.
3. Powercalc will show discovered Cync lights under **Discovered** (or auto-create their power & energy sensors if Powercalc's auto-create discovery option is enabled). Click **Configure** on each discovered device to confirm and create its virtual power (`W`) and energy (`kWh`) sensors.

### Troubleshooting discovery

If a light isn't discovered:

1. Check **Settings → Devices & Services → MQTT → `<your light>` → Device info** and confirm:
   - **Manufacturer** is `Savant`
   - **Model ID** matches one of the folder names (or `aliases`) inside `/config/powercalc/profiles/savant/`.
   - If the light's `deviceType` doesn't have a `wattage` in [`model_info.py`](../src/cync_lan/metadata/model_info.py) yet (for example `"Full Color Light (Unknown)"`), no profile is generated for it until its wattage is added.
2. Temporarily enable Powercalc discovery debug logging in `configuration.yaml`:
   ```yaml
   logger:
     default: info
     logs:
       custom_components.powercalc.discovery: debug
       custom_components.powercalc.power_profile: debug
   ```
   Restart HA and check **Settings → System → Logs** for lines like `Found model information on device (manufacturer=Savant, model=..., model_id=...)` to see exactly what Powercalc matched or skipped.

---

## Measuring Proper LUT Curves with the Powercalc Measure App

To replace the linear estimate with a true **Look-Up Table (LUT)** curve covering brightness, color temperature, and RGB colors — or to contribute an official profile upstream to Powercalc — use the **Powercalc Measure** tool. It automates stepping your light through every brightness/color combination while reading a power meter.

### What you need

- **One Cync light** to measure (a single bulb in a lamp, or a single fixture/strip wired to a test plug).
  - Measure **one** unit at a time on the smart plug (no other devices sharing the plug, and don't put a smart bulb behind a wall dimmer).
- **A power-monitoring smart plug** that reports wattage accurately down to ~0.1 W (for example: Shelly Plug S / Plus Plug US, TP-Link Kasa/Tapo with energy monitoring, Tasmota/ESPHome flashed plug, or a Zigbee metering plug exposed in Home Assistant).
- Your Cync light already working in Home Assistant via `cync-lan` (e.g. `light.cync_lan_<home>_<id>`).

### Method 1: Powercalc Measure Home Assistant App (Recommended for HA OS)

Home Assistant OS users can run Powercalc's official guided Web UI app directly inside Home Assistant — no manual tokens or config files required.

1. **Install the Powercalc Measure app:**
   - In Home Assistant, go to **Settings → Apps → App store** (or **Add-ons → Add-on Store**).
   - Open the top-right **⋮** menu → **Repositories** and add:
     ```text
     https://github.com/bramstroker/powercalc-measure-app
     ```
   - Search for **Powercalc Measure**, click **Install**, then **Start** and **Open Web UI** (optionally enable *Show in sidebar*).

2. **Prepare the light before starting:**
   - Pause any Home Assistant automations, schedules, or integrations (such as *Adaptive Lighting* or motion rules) that might change the light while measuring.
   - Check the light's `supported_color_modes` in **Developer Tools → States** (e.g. `brightness`, `color_temp`, `rgb`) so you know which modes apply.
   - Make sure the Cync light responds reliably in HA right now (ideally direct TCP connected, or close to a Wi-Fi bridge if BTLE-only).

3. **Configure and run the measurement in the Web UI:**
   - Choose **Light** as the measurement type.
   - Select your Home Assistant light entity (`light.cync_lan_...`).
   - Select your power meter: either the Home Assistant power sensor entity from your smart plug, or a direct plug connection (Shelly, Kasa, Tapo, etc. — direct local polling is often faster and less throttled than cloud-backed sensors).
   - Choose the color modes to measure:
     - **Dimmable-only bulb:** `brightness`
     - **Tunable-white bulb:** `color_temp` (and `brightness` if applicable)
     - **Full-color bulb/fixture:** `color_temp` and `hs` (color)
   - **Tip for Cync lights:** Because commands traverse MQTT → Cync TCP/BTLE mesh and bulbs ramp smoothly, give the light enough settle/sleep time between steps if your plug readings look noisy or lag behind changes (2–4 seconds is usually plenty for direct Wi-Fi devices; increase slightly for BTLE-only bulbs).
   - Run the preflight check and start the measurement. Expect:
     - Standby + brightness sweep: a few minutes
     - Color temperature sweep: ~10–20 minutes
     - Full HS color sweep: ~1–2+ hours (best run unattended)

4. **Review and export the results:**
   - Inspect the generated power curve plots in the Measure app UI to confirm standby power, min brightness, max white wattage, and smooth curves (no obvious spikes/dropouts from missed commands).
   - Export/download the resulting profile files:
     - `model.json`
     - Compressed LUT CSV files (`brightness.csv.gz`, `color_temp.csv.gz`, `hs.csv.gz`, depending on the modes measured)

### Method 2: Powercalc Measure CLI via Docker (HA Container / Core)

If you run Home Assistant Container or Core (without the Supervisor app store), use the Docker CLI version of the same engine (`LIGHT_CONTROLLER=hass` + your smart plug). Follow Powercalc's official guide at:

- [Powercalc Measure Tool Documentation](https://docs.powercalc.nl/contributing/measure-tool/introduction/)

Outputs are written to `powercalc-measure/export/<model_id>/` and have the exact same `model.json` + `*.csv.gz` format as the HA App.

---

## Using & Sharing Your Measured Profile

### Use it immediately in Home Assistant

1. Copy your measured `model.json` and `*.csv.gz` files into:
   ```text
   /config/powercalc/profiles/savant/<model_id>/
   ```
   where `<model_id>` matches the device's **Model ID** in Home Assistant (e.g. `CFIXCNLR6CRVD` or `cync_type_41`).
2. Make sure `model.json` includes any relevant `aliases` (such as `cync_type_<id>`) if you want it to match by type ID as well.
3. Run **`powercalc.update_library`** or restart Home Assistant. Powercalc will load your local LUT profile instead of the linear estimate.
   - If you use `CYNC_POWERCALC_PROFILES_DIR`, `cync-lan` detects that `model.json` was not generated by `cync-lan` and leaves your measured profile untouched on future restarts.

### Share your measurements back

- **For all Powercalc users (upstream):** Submit your measured LUT profile (`model.json` + `*.csv.gz`) as a pull request to [`bramstroker/homeassistant-powercalc`](https://github.com/bramstroker/homeassistant-powercalc) following their [contributing guide](https://docs.powercalc.nl/contributing/measure-tool/introduction/). Because `cync-lan` publishes real SKU `model_id`s, upstream Powercalc profiles will auto-discover for every CyncLAN user once merged.
- **For `cync-lan`'s linear fallback:** Even a quick 3-point reading (**off** → `standby_power`, **1% brightness** → `min_power`, **100% white** → `wattage`) can be added to `LightCharacteristics` in [`src/cync_lan/metadata/model_info.py`](../src/cync_lan/metadata/model_info.py) via a PR or issue so users without LUT files get tighter estimates.
