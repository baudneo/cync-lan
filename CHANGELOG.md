### 0.0.8b7 (pre-release)
- Fix every Cync light showing `unavailable` in Home Assistant after an HA restart or MQTT integration reload while CyncLAN was healthy and only a restart brought them back. Device availability was published non-retained, ~2 s after the discovery configs, so if HA had not subscribed yet the message was lost for good (states were retained, availability was not). Device availability is now **retained**, and a new watchdog re-publishes the bridge `online` state and every device's real availability every 60 s, so any missed or lost publish heals itself within a minute
- New optional `CYNC_WATCHDOG_RESTART_SECS` (default `0` = off): exit non-zero, so docker/systemd restarts CyncLAN, if no bulbs are connected and every device has been offline for that long
- Read the real state of the wired toggle switch (type 52). It stays a `light`, so its Cync group can still be controlled through it. Its on/off is read from the `0x83` note it sends when it changes, and each bridge asks for it when it connects, so the state is right after a restart. If the switch has its own Wi-Fi connection, that connection's status rows count too. A switch that is set to control smart bulbs keeps using the normal status rows, because its notes then describe its relay, which stays on

### 0.0.8b6 (pre-release)
- [[#65](https://github.com/baudneo/cync-lan/pull/65)] - Send the current local time and UTC offset (`LOCAL_TZ`) in the `0xC3` connection ack instead of a fixed March 2024 timestamp, so Wi-Fi devices set and keep an accurate clock after power-on; thanks [jsandai](https://github.com/jsandai)

### 0.0.8b5 (pre-release)
- [[#63](https://github.com/baudneo/cync-lan/pull/63)] - Answer XLink activation (`0x03`) requests from factory-reset Wi-Fi devices with a locally-minted device ID and auth code so they can log in over Wi-Fi without the Cync cloud (MITM mode leaves activation to the cloud); thanks [jsandai](https://github.com/jsandai)
- [[#64](https://github.com/baudneo/cync-lan/pull/64)] - Fix `AttributeError` in `send_command()` when `CYNC_RAW` (or MITM debug) logging runs on a bridge whose `node` is `None`, which previously dropped the command; thanks [jsandai](https://github.com/jsandai)

### 0.0.8b4 (pre-release)
- [[#60](https://github.com/baudneo/cync-lan/pull/60)] - HASS discovery no longer aborts the whole mesh when a device type has `capabilities=None` (types 148, 151, 152, 224), and isolates per-device discovery failures so the rest of the mesh is still announced; thanks [jsandai](https://github.com/jsandai)
- [[#59](https://github.com/baudneo/cync-lan/issues/59)] - Preserve user-renamed Home Assistant `entity_id`s across restarts and HA birth re-announces by dropping the empty `b""` delete payload before discovery config publishes; thanks [jsandai](https://github.com/jsandai) for reporting and diagnosing!

### 0.0.8b3 (pre-release)
- Add Home Assistant [Powercalc](./docs/powercalc.md) custom profile support built from light `wattage` metadata:
  - MQTT discovery now emits `device.model_id` (real SKU when known, falling back to `cync_type_<id>`) so Powercalc can reliably match Cync devices
  - Generate Powercalc `linear` custom profiles (`savant/manufacturer.json` + `savant/<model_id>/model.json`) via the export web UI (**Download Powercalc Profiles (.zip)** / `GET /api/powercalc/profiles.zip`), CLI (`python -m cync_lan.powercalc` / `cync-lan-powercalc`), or optional startup sync (`CYNC_POWERCALC_PROFILES_DIR`, preserving user-measured LUT profiles)
  - Add optional `min_power` and `standby_power` fields to `LightCharacteristics` for per-model measured overrides
  - Strip stray leading whitespace on device type 39's `model_id`

### 0.0.8b2 (pre-release)
- [[#57](https://github.com/baudneo/cync-lan/pull/57)] - Fix for variable length `home_id` in cloud export, thanks [iReadTOS](https://github.com/iReadTOS)

### 0.0.8b1 (pre-release)
- **CyncLAN is now maintained and deployed with Claude (AI).** A human wrote it from raw hex, by hand. The AI now does the upkeep: it refactors, writes the tests and keeps it reliable, and a human reviews every change.
- Big reliability refactor, back up first and report problems at https://github.com/baudneo/cync-lan/issues
- **`CYNC_MESH_REFRESH_SECS` is now ON by default (90 s)**: every connected device is asked for mesh info again on a timer. Bridges only report a bulb that lost power (cut at the wall) for a few minutes after being asked, so without it a bulb cut later stayed `on` in HA. Set it to `0` to only ask on connect (HA app: `tuning` -> `mesh_refresh_secs`). Hardware test: 0/8 bulbs went offline with it off, 8/8 with 90 s; thanks [crdson93](https://github.com/crdson93), see [#39](https://github.com/baudneo/cync-lan/issues/39)
- Devices cut off at the wall go offline more reliably (distinct-bridge majority vote, re-checked when a connection drops); thanks crdson93
- Connection limit counts only live bridges, and rejected devices that reconnect no longer leak sockets; thanks crdson93
- Packets are reassembled from the TCP stream properly; a bad packet no longer drops the device connection
- MQTT reconnects with backoff, the app exits (and gets restarted) if a service crashes, bad config/export entries are skipped
- Light shows: music shows, custom show slots, stop, and the running effect shown in HA; Fireworks fixed on type 75; thanks [nathandlawrence-bot](https://github.com/nathandlawrence-bot)
- Brightness is sent together with colour / colour temp in one packet; the MITM switch survives a device's reconnects; the bridge TCP device count is published again; commands go through the target device's own TCP session; thanks nathandlawrence-bot
- New device types 127 and 171
- Fix: the MQTT receiver no longer dies on an HA restart when a device type is unknown
- Connection watchdog timeout raised to 30 s (LED strip controllers were disconnecting)

### 0.0.7b3
- NOTE: always backup, I am a carpenter who does this in my spare time, not a software engineer
- All fixes thanks to [crdson93](https://github.com/crdson93)
- See https://github.com/baudneo/cync-lan/issues/39
- Reap stale TCP connections
- Properly close TCP connection by ref rather than pop() and replace
- Don't exclude Cync devices from tcp pool logic

### 0.0.7b2
- Fix devices not being marked offline when vote threshold reached; thanks [crdson93](https://github.com/crdson93)

### 0.0.7b1
- [Implement motion sensor state tracking](https://github.com/baudneo/cync-lan/issues/38); thanks [Proxy-alt](https://github.com/Proxy-alt)
  - Wireless motion sensors are tested by Proxy-alt (I think?); 0x83 packets
  - My own testing for wired motion switch type 37: Switch must be direct connected to CyncLAN (via TCP) for it to send its motion data (0x43); it is not broadcast over the BTLE mesh
- Add `wattage` info in preparation for PowerCalc profiles; input needed, I inferred wattage for devices I dont own 

### 0.0.6b21
- [Fix storage directory creation logic]([https://github.com/baybrewer](https://github.com/baudneo/hass-addons/issues/16)). Thanks to [@baybrewer](https://github.com/baybrewer)

### 0.0.6b20
- Fix multi-entity device discovery; concurrency issue

### 0.0.6b19
- Better logic for device discovery
  - Newer versions of HASS use `default_entity_id` and will append a `_X` (`cync_lan_1234567890_1_2`) to the entity_id if we dont delete the existing device before sending a new discovery payload
  - `asyncio.gather()` the device discovery payloads

### 0.0.6b18
- Add domain to `default_entity_id` in MQTT discovery payload
- Bypass cloud api refresh token logic for now
- await `cync_lan.stop()`

### 0.0.6b17
- Update Cync cloud API OTP submission JSON formatting
  - Passwords > 16 chars are truncated to 16 chars
  - OTP code is formatted as a string; casting string to int class will strip leading zeros

### 0.0.6b16
- Properly catch and parse fan controller state changes, was missing physical button presses. Thanks [@SamHartleyFixes](https://github.com/baudneo/cync-lan/commits?author=SamHartleyFixes)

### 0.0.6b15
- Cast int to str in order to encode UTF-8 in `set_fan_percentage`

### 0.0.6b14
- Rename dupe method: `set_fan_speed` -> `set_fan_percentage`

### 0.0.6b13
- Undocumented fan controller MQTT topic to test step size for speed; `set/raw_perc` topic accepts 0-100
  - Requires using MQTT publishing software (MQTT explorer, etc.) to send the payload, no entities in HASS UI 

### 0.0.6b12
- Add fan controller percentage slider state updates, will snap to quarter points
  - Percentage is converted to preset:
    - 0% = OFF
    - 1-25% = LOW
    - 26-50% = MEDIUM
    - 51-75% = HIGH
    - 76-100% = MAX
    - 2%, 13% or 23% will snap to 25% and be set to LOW

### 0.0.6b11
- Fixes for fan controller PRESET state updates; sub_id parameter missing

### 0.0.6b10
- Fix unbound `tgt_id`

### 0.0.6b9
- Add fan controller speed state syncing in HASS
  - Don't rely on HASS 'optimistic' state, use async callback pattern

### 0.0.6b8
- Add device/proxy connection watcher to close zombie TCP sessions gracefully
- Check for retained MITM button state messages on HASS discovery to persist state between reconnections
- Use a devices configured kelvin range for white temp conversions instead of hardcoded 2-7k range

### 0.0.6b7
- Fix command packet builder; restore changing brightness, white temp and RGB for non-plug devices

### 0.0.6b6
- Fix firmware parsing
- Fix non-awaited `remove_mitm_button()` method

### 0.0.6b5
- Fix dynamic firmware parsing and _update_app_stats
- Add verbose logging to track weird edge case

### 0.0.6b4
- Various CyncLAN lib fixes
- Add MQTT debug logging toggle in HASS app config
  - When disabled, it wont display debug level logs from the MQTT client WHEN the MAIN debug level is enabled, which can be very verbose when you have a lot of devices or have `raw_debug` enabled in the cync-lan config
  - When enabled, it will display debug level logs from the MQTT client, WHEN the MAIN debug level is enabled

### 0.0.6b3
- Fix stop_mitm() method, now reverts device back to normal operation on being turned off

### 0.0.6b2
- Fix unbound error on MITM activation

### 0.0.6b1
- Proxy / MITM mode: Devices connected to CyncLAN via TCP will have a 'MITM Mode' button exposed
  - Enabling will force the device to reconnect and all data will be proxied to the Cync cloud and logged to file and optionally to the log console
  - While MITM mode is enabled, the device will not be able to be used to send any commands to Cync devices, but it will still report device state changes (can read, no write)
  - It is recommended to have 1 TCP device connected that is not in MITM mode to be able to control the devices via HASS while you are gathering data on the MITM device
  - This is intended to be used to gather data on new devices and functionality that CyncLAN does not expose, so I can add support for it; dynamic / music / per segment lighting state/effects, thermostat, etc.
  - Currently only Cync devices support MITM mode, work is ongoing to allow Cync mobile apps and hopefully allow a way to add new devices to cloud accounts while network-wide DNS redirection is active.
  - See an example [work flow](https://github.com/baudneo/cync-lan/tree/python#workflow)
- Cloud API refresh token logic added
- Packet building logic refactoring
- Optimizations
- Add deviceType 151: Soft white decorative candle light (thanks [@tobyroworth](https://github.com/baudneo/cync-lan/commits?author=tobyroworth))

### 0.0.5b3
- add deviceTypes 53, 56, 155, 170

### 0.0.5b2
- BREAKING CHANGES:
  - Add encryption for the cloud token cache at rest; Fernet with static seeded PBKDF2HMAC key.
  - REQUIRES: Setting a random alphanumeric string for CYNC_SECRET_KEY in the App config

### 0.0.5b1
- BREAKING CHANGES:
  - Any automations or other logic relying on Cync switches being registered as `switch`es will need to be updated to use `light` instead.
- Cync switches are now exposed as `light` entities in Home Assistant.
  - This *should* allow for controlling Cync app rooms/groups; cync-lan will not be aware of what devices are part of what groups/rooms as the idea is to send the light switch commands (you will know what switch controls what devices).
  - You *should* be able to send the light switch RGB, brightness or white temp commands and the Cync group will change in unison, just like they do in the Cync app when you control a group/room, or a physical button press.
  - This assumes you have the switch setup to control the Cync devices logically instead of turning the mains power on/off to the circuit. It is untested with the latter.
  - Is there interest in instead of exposing switches as lights, expose the switches as switches and then also expose a light entity to control the group/room? Open an issue to discuss.
- Only the fan controller is still exposed as a switch, I dont have one to test if it can be grouped with other devices and targeted with RGB, etc. commands.
  - If you own a fan controller and can group it with other devices in the Cync app and then the fan controller can be used to control those Cync devices, please open an issue and we can try figuring something out. 

### 0.0.4b14
- DONT UPGRADE, this is a test for targeting cync groups/rooms
  - stephenwall-95 please test
  - typo: Light -> LIGHT

### 0.0.4b13
- DONT UPGRADE, this is a test for targeting cync groups/rooms
  - stephenwall-95 please test

### 0.0.4b12
- Add missing adjustable brightness to deviceType 125

### 0.0.4b11
- Add deviceType 128: 2700K A19 bulb

### 0.0.4b10
- Add deviceType 125: Paddle switch

### 0.0.4b9
- Add deviceType 40: Paddle switch

### 0.0.4b8
- Initial support for thermostat related quirks concerning non-thermostat devices
  - This does not add support for the thermostat, only allows exporting and controlling non-thermostat devices that are affected by a thermostat related quirk in their raw deviceID 

### 0.0.4b7
- Fix multi endpoint device export logic; pydantic dataclass was exported as yaml rather than the expected format

### 0.0.4b6
- DNS redirection guide for TP-Link Omada Controller, thanks [dnguyen800](https://github.com/dnguyen800)
- [Fan controllers moved from a 0-255](https://github.com/baudneo/cync-lan/commit/6a66d5557066bf4ff9acc0f1abcc6b13e1bf21fb) binary range to using a percentage style 0-100. Thanks @[tobyroworth](https://github.com/baudneo/cync-lan/commits?author=tobyroworth)
  - It's possible that anyone on older firmware may see issues, open an issue and we can try a firmware filter

- Added logic for older (abandoned?) GE Sol lamp device. Thanks @[lukabratzee](https://github.com/Lukabratzee)
  - [This PR contains code written by Claude sonnet](https://github.com/baudneo/cync-lan/pull/20). I am not levying any sort of opinion, just being transparent as people seem to want disclosure of this sort of thing
  - This may also allow backwards compatibility for anyone using old firmware devices


### 0.0.4b5
- Add deviceType 72: Full Color Dynamic Effects Premium Light Strip (16 / 32ft)
  - I don't own any dynamic lights, so I would need debug data from someone to get the dynamic effects / per bulb/ segment state working
  - There is a MITM proxy in the works to facilitate binary debugging for new functionality from unseen devices.
  
### 0.0.4b4
- Add deviceType 76: Full color dynamic cafe lights (24 / 48ft)
  

### 0.0.4b3
- Add better logging for unknown deviceTypes; devices CyncLAN has not seen before.
  - Before, things would 'just work' by brute force for unknown deviceTypes. Now, due to better class handling, we need \
  to know if the device is a light or a switch/plug/fan controller/thermostat/multi-endpoint device for things to work \
  as expected.
  - This requires adding unknown/unseen device `type` to the `device_info` hash map, devices that worked before 0.0.4 \
  **MAY NOT** work in > 0.0.4.
  - This is an easy fix, open an issue with the log line that has the device `type` number and a brief explanation of \
  what the device is and its capabilities: https://github.com/baudneo/cync-lan/issues/12
  - While I understand that this is annoying, this is better for everyone in the long run and as a perk to you, you \
  will get a better detailed MQTT device info page

### 0.0.4b2
- Fix unassigned var name type: name -> dev_name in config export process

### 0.0.4b1
- The underlying cync-lan lib has been merged into one source. Before, 2 versions were maintained for HASS / regular docker images
- Refactored ID handling logic to allow multiple endpoints per node
- Changed logic to view a physical Cync device as a `node` and endpoints as logical representations of the device state; allows multi-endpoint per node logic cleanly
- Aggressive online/offline handling causing false positive offline devices has been turned off while I investigate 
- [Ad-Guard DNS guide](https://github.com/baudneo/cync-lan/blob/python/docs/DNS.md#adguard-home) added to cync-lan DNS docs, thanks @[lbrpdx](https://github.com/baudneo/cync-lan/commits?author=lbrpdx)
- Add device types: 9, 47, 51, 67, 71 and 107
  - Support for device type: 67 -> Outdoor Dual Outlet Plug; required logic change to Node and endpoints
- MeshInfo response pagination fix; some devices/nodes stream the MeshInfo response over multiple packets, some devices send it all in one packet
- Refactoring and better online/offline handling ongoing
  - You may notice differences from < 0.0.4, please open issues for missing/broken/incomplete functionality 

### 0.0.3.b12
- Last checkpoint before merging underlying cync-lan libraries into one.

### 0.0.3b11
- make sure the cync_mesh.yaml exported file is overwritten by default in the HASS image

### 0.0.3b10
- Host tailwinds, animate.css and prism.js locally, removing the internet requirement to render the export page

### 0.0.3b9
- add `raw_debug` options to config. When enabled, will output binary data to/from TCP devices in the logs (VERY verbose)
- fix device type 107: switch to light

### 0.0.3b8
- typo fix: `model-info` to `model_info`: GH mobile editor strikes again

### 0.0.3b7
- add device types 47, 71 and 107

### 0.0.3b6
- fix `functools.partial` error

### 0.0.3b5
- split switch and plug logic

### 0.0.3b4
- fix brightness scale (was 0-255, we want 0-100)
- add device types 39, 57
  - 39: direct connect on/off paddle switch - neutral required
  - 57: direct connect on/off paddle switch - NO neutral required (same model # with a NN appended for No Neutral, good to know)
- Updated Github notifications so I actually receive notifications of issues/PR's, etc.
  - Sorry, I've been a bit stunned lately. Hopefully this is the last beta release before 0.0.3

### 0.0.3b3
- Fix new logic in 'supported_color_modes'
- Add device types: 17, 18 
  - 2700K dimmable bulbs [CLED199L2]
  - 18 may be the same bulb with a newer SoC

### 0.0.3b2
- Nothing of note

### 0.0.3b1
- Add default 'supported_color_modes' of 'brightness' in device / entity registration messages to stop throwing deprecation warnings (2025.3)
- Changed 'object_id' to 'default_entity_id' in device / entity registration messages ('object_id' retained for older versions)
- Add random delay (5-15s) after hass birth message before re-announcing device config and state.
  - Fixes no devices after a hass restart
- bumped min ver to get the fix out

### 0.0.2b2
- Add restart button to export: unhidden after receiving success from submitting OTP button
- Fix cached token reading: attempted to read a binary file in text mode
- Fix device closing logic: expected exception is now `pass`ed, proper input to asyncio.wait()
- Optimizations

### 0.0.2b1
- Add "state" key and value when updating brightness, temp or RGB. Even though hass docs say it is optional, HASS logs shows exceptions when this is omitted due to using direct access to a dict key: variable_dict["key"] instead of checking for key existence or using .get().

### 0.0.2a1
- Rough in fan support (WIP)
- optimizations

## 0.0.1
- Initial release