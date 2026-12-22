"""Type 52 (wired toggle switch) announces on/off only through a relayed 0xEA note, and only when it changes.

The packets are real ones, captured on 2026-12-22 while the switch was turned on and off through three Wi-Fi bridges.
"""
import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio

from cync_lan import mqtt_client as m
from cync_lan.devices import device as device_mod
from cync_lan.devices.device import CyncDevice
from cync_lan.devices.session import CyncTCPSession
from cync_lan.structs import EntityState

TAIL = " 00" * 17
ON = bytes.fromhex("7e 1f 00 00 00 fa 8e 20 00 31 d6 6c 1e 00 ff ff ea 11 02 1e 83 01 00 a8" + TAIL + " 84 7e")
OFF = bytes.fromhex("7e 1f 00 00 00 fa 8e 20 00 7b ad b1 1e 00 ff ff ea 11 02 1e 83 01 00 05" + TAIL + " 47 7e")
ANSWER_OFF = bytes.fromhex("7e 05 00 00 00 fa 8e 20 00 06 ff 47 1e 00 18 00 ea 11 02 1e 83 01 00 05" + TAIL + " d4 7e")
OTHER_NOTE = bytes.fromhex("7e 1f 00 00 00 fa 8e 20 00 2b b5 de 1e 00 ff ff ea 11 02 1e 83 01 3d 3a" + TAIL + " 9e 7e")


@pytest_asyncio.fixture
async def env(monkeypatch):
    switch = CyncDevice(30, dev_type=52, name="Porch", entities={0: EntityState(dev_id=30, name="Porch")})
    m.MQTTClient._instance = None
    m.g.ncync_server = SimpleNamespace(
        node_devices={30: switch}, get_dev_tcp_pool=AsyncMock(return_value=[]), shutting_down=False)
    m.g.env = SimpleNamespace(app_mitm_logging=False)
    m.g.tasks = []
    client = m.MQTTClient()
    client.pub_entity_state = AsyncMock(return_value=True)
    client.pub_online = AsyncMock(return_value=True)
    m.g.mqtt_client = client
    session = CyncTCPSession(None, None, "10.0.0.1")
    session.write = AsyncMock(return_value=True)
    session.ready_to_control = True

    async def receive(data):
        await session._handle_83_packet(data, b"\x00\x00\x00", b"", "t:")

    return SimpleNamespace(
        switch=switch, client=client, session=session, receive=receive,
        sent=lambda: [json.loads(c.args[1])["state"] for c in client.pub_entity_state.await_args_list],
    )


SETTINGS, STATE = b"\x10\x01", b"\x10\x03"


def asked(session):
    """What was asked of the switch through this session, in order."""
    return [c.args[0][-4:-2] for c in session.write.await_args_list if b"\xea\x11\x02" in c.args[0]]


def bridge(ip="10.0.0.2"):
    session = CyncTCPSession(None, None, ip)
    session.queue_id = b"\x00\x00\x00\x02"
    session.ready_to_control = True
    session.write = AsyncMock(return_value=True)
    return session


async def test_its_own_reports_drive_the_state(env):
    await env.receive(ON)
    await env.receive(OFF)
    assert env.sent() == ["ON", "OFF"]
    assert env.switch.online is True


async def test_a_byte_escaped_earlier_in_the_packet_does_not_hide_the_report(env):
    await env.receive(ON.replace(b"\x31\xd6\x6c", b"\x7d\x5e\xd6\x6c"))
    assert env.sent() == ["ON"]


@pytest.mark.parametrize("packet", [OTHER_NOTE, ON.replace(b"\x00\xa8", b"\x00\x3a")])
async def test_unrecognised_notes_change_nothing(env, packet):
    await env.receive(packet)
    assert env.sent() == []


async def test_blank_mesh_rows_neither_turn_it_off_nor_vote_it_offline(env):
    await env.receive(ON)
    for seen in (1, 0):
        row = EntityState(dev_id=30, name="Porch", power=0, recently_seen=seen)
        await env.switch.handle_entity_update(row, from_pkt="0x73", bridge_ip="10.0.0.1")
    assert env.sent() == ["ON"]
    assert env.switch.online is True


async def test_a_bridge_connecting_does_not_bring_back_a_switch_that_lost_power(env, monkeypatch):
    await env.receive(OWN_MESH_INFO)
    await env.receive(ON)
    env.session._closed = True
    await env.switch._recheck_reachable(grace=0, answer=0)
    assert env.switch.online is False
    env.client.pub_entity_state.reset_mock()
    monkeypatch.setattr(asyncio, "sleep", AsyncMock())
    other = bridge()
    other.ask_for_mesh_info = AsyncMock()
    other.start_mesh_refresh = lambda: None
    await other.send_a3()
    assert env.switch.online is False and env.sent() == []
    other.write.reset_mock()
    await other._query_note_switches(unknown_only=True)  # the periodic refresh keeps asking
    assert asked(other) == [SETTINGS, STATE]


async def test_each_bridge_asks_for_the_state_when_it_connects(env, monkeypatch):
    monkeypatch.setattr(asyncio, "sleep", AsyncMock())
    env.session.queue_id = b"\x00\x00\x00\x01"
    env.session.ask_for_mesh_info = AsyncMock()
    env.session.start_mesh_refresh = lambda: None
    monkeypatch.setattr(env.session, "get_ctrl_msg_id_bytes", lambda: [5, 0])
    await env.session.send_a3()
    # the exact packet a type 52 answered on 2026-12-22; the same command without the 8e wrapper is dropped by the bridge
    assert env.session.write.await_args.args[0].endswith(
        bytes.fromhex("7e 05 00 00 00 f8 8e 0c 00 05 00 00 00 00 1e 00 ea 11 02 10 03 cd 7e")
    )
    await env.receive(ANSWER_OFF)
    assert env.sent() == ["OFF"]
    assert env.switch.online is True


async def test_mesh_refresh_asks_for_the_state_only_while_it_is_unknown(env):
    env.session.queue_id = b"\x00\x00\x00\x01"
    await env.session._query_note_switches(unknown_only=True)
    assert asked(env.session) == [SETTINGS, STATE]
    await env.receive(ANSWER_OFF)
    env.session.write.reset_mock()
    await env.session._query_note_switches(unknown_only=True)
    assert asked(env.session) == [SETTINGS]  # these can be changed in the app at any time


# the switch's own MeshInfo over its own Wi-Fi, 2026-12-22 (first two rows of 17); row 1 is itself
OWN_MESH_INFO = bytes.fromhex(
    "7e 1f 00 00 00 f9 52 9e 01 11 00 00 00 11 00"
    " 1e 00 30 01 00 00 30 01 01 00 00 00 64 00 00 00 00 00 00 00 00 00 00 00"
    " 14 00 00 01 00 00 00 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 7e")


def own_row(power, seen=1):
    return EntityState(dev_id=30, name="Porch", power=power, recently_seen=seen)


async def test_its_own_connection_is_recognised_and_its_rows_count(env):
    await env.switch.handle_entity_update(own_row(1), from_pkt="0x83", bridge_ip="10.0.0.1")
    assert env.sent() == []
    await env.receive(OWN_MESH_INFO)
    assert env.switch.tcp_session is env.session and env.session.node is env.switch
    assert env.switch.online is True and env.sent()[-1] == "ON"  # the power in its own row
    await env.switch.handle_entity_update(own_row(0), from_pkt="0x83", bridge_ip="10.0.0.1")
    assert env.sent()[-1] == "OFF"


async def test_its_own_mesh_info_gives_the_state_when_its_answer_does_not(env):
    # settled at off, the switch answered 0x32 for 50 minutes on 2026-12-22, so a restart left it unknown
    await env.receive(ANSWER_OFF.replace(b"\x01\x00\x05", b"\x01\x00\x32"))
    assert env.sent() == []
    off = bytearray(OWN_MESH_INFO)
    off[23] = off[27] = 0
    await env.receive(bytes(off))
    assert env.sent()[-1] == "OFF"


async def test_its_mesh_info_does_not_override_a_known_state(env):
    await env.receive(OFF)
    await env.receive(OWN_MESH_INFO)  # says on
    assert env.sent() == ["OFF"]


async def test_other_bridges_blank_rows_stay_ignored_next_to_its_own_connection(env):
    await env.receive(ON)
    await env.receive(OWN_MESH_INFO)
    for ip in ("10.0.0.2", None):
        await env.switch.handle_entity_update(own_row(0), from_pkt="0x73", bridge_ip=ip)
    await env.switch.handle_entity_update(own_row(0, seen=0), from_pkt="0x83", bridge_ip="10.0.0.1")
    assert env.sent() == ["ON"] and env.switch.online is True


async def test_another_devices_mesh_info_does_not_claim_the_connection(env):
    env.m_other = CyncDevice(20, dev_type=65, name="Plug")
    m.g.ncync_server.node_devices[20] = env.m_other
    await env.receive(OWN_MESH_INFO[:15] + OWN_MESH_INFO[39:63] + OWN_MESH_INFO[15:39] + OWN_MESH_INFO[63:])
    assert env.session.node is None and env.switch.tcp_session is None


async def test_reports_still_count_after_its_own_connection_drops(env):
    await env.receive(OWN_MESH_INFO)
    env.client.pub_entity_state.reset_mock()
    env.session._closed = True
    await env.receive(ON)
    await env.switch.handle_entity_update(own_row(0), from_pkt="0x83", bridge_ip="10.0.0.1")
    assert env.sent() == ["ON"]


@pytest.mark.parametrize("answers", [True, False])
async def test_losing_its_connection_asks_the_mesh_before_marking_it_offline(env, answers):
    await env.receive(OWN_MESH_INFO)
    await env.receive(ON)
    other = bridge()

    async def ask(data):
        if answers and data[0] == 0x73:
            await other._handle_83_packet(ANSWER_OFF, b"\x00\x00\x00", b"", "t:")
        return True

    other.write = AsyncMock(side_effect=ask)
    m.g.ncync_server.get_dev_tcp_pool = AsyncMock(return_value=[other])
    env.session._closed = True
    await env.switch._recheck_reachable(grace=0, answer=0)
    assert [c.args[0][0] for c in other.write.await_args_list].count(0x73) == 1
    assert env.switch.online is answers


async def test_an_unclear_answer_still_proves_it_has_power(env):
    await env.receive(OWN_MESH_INFO)
    await env.receive(OFF)
    other = bridge()

    async def ask(data):
        if data[0] == 0x73:
            await other._handle_83_packet(ANSWER_OFF.replace(b"\x01\x00\x05", b"\x01\x00\x32"), b"\x00\x00\x00", b"", "t:")
        return True

    other.write = AsyncMock(side_effect=ask)
    m.g.ncync_server.get_dev_tcp_pool = AsyncMock(return_value=[other])
    env.session._closed = True
    await env.switch._recheck_reachable(grace=0, answer=0)
    assert env.switch.online is True and env.sent()[-1] == "OFF"


async def test_with_no_other_bridge_a_lost_connection_means_offline(env):
    await env.receive(OWN_MESH_INFO)
    env.session._closed = True
    await env.switch._recheck_reachable(grace=0, answer=0)
    assert env.switch.online is False


async def test_a_failing_bridge_does_not_stop_the_others_being_asked(env):
    await env.receive(OWN_MESH_INFO)
    env.session._closed = True
    bad, good = bridge("10.0.0.2"), bridge("10.0.0.3")
    bad.write.side_effect = ConnectionResetError
    m.g.ncync_server.get_dev_tcp_pool = AsyncMock(return_value=[bad, good])
    await env.switch._recheck_reachable(grace=0, answer=0)
    good.write.assert_awaited_once()
    assert env.switch.online is False


async def test_a_bridge_that_cannot_be_asked_yet_proves_nothing(env):
    await env.receive(OWN_MESH_INFO)
    env.session._closed = True
    unready = bridge()
    unready.ready_to_control = False
    m.g.ncync_server.get_dev_tcp_pool = AsyncMock(return_value=[unready])
    task = asyncio.create_task(env.switch._recheck_reachable(grace=0.01, answer=0))
    await asyncio.sleep(0.05)
    assert env.switch.online is True and not task.done()
    unready.ready_to_control = True
    await asyncio.wait_for(task, 1)
    assert env.switch.online is False


async def test_shutdown_starts_no_check(env):
    await env.receive(OWN_MESH_INFO)
    m.g.ncync_server.shutting_down = True
    env.switch.own_session_lost()
    assert env.switch._recheck_task is None


async def test_a_config_entry_without_endpoints_still_reports(env):
    env.switch.entities = {}
    await env.receive(ON)
    assert env.sent() == ["ON"]


async def test_escaped_bytes_in_its_packets(env):
    # five records make the length byte 7e, which arrives as 7d 5e and shifts everything after it
    await env.receive(OWN_MESH_INFO[:7] + b"\x7d\x5e\x00" + OWN_MESH_INFO[9:])
    assert env.session.node is env.switch
    # and an id of 0x7d is escaped inside the note
    m.g.ncync_server.node_devices[125] = CyncDevice(
        125, dev_type=52, name="Hall", entities={0: EntityState(dev_id=125, name="Hall")})
    await env.receive(ON.replace(b"\xea\x11\x02\x1e", b"\xea\x11\x02\x7d\x5d"))
    assert m.g.ncync_server.node_devices[125].online is True


async def test_a_quick_reconnect_is_not_questioned(env):
    await env.receive(OWN_MESH_INFO)
    m.g.ncync_server.get_dev_tcp_pool = AsyncMock(side_effect=AssertionError("asked"))
    await env.switch._recheck_reachable(grace=0, answer=0)


async def test_closing_its_own_session_starts_the_check(env, monkeypatch):
    await env.receive(OWN_MESH_INFO)
    ran = asyncio.Event()

    async def recheck(self):
        ran.set()

    monkeypatch.setattr(CyncDevice, "_recheck_reachable", recheck)
    m.g.ncync_server.tcp_connections = {}
    m.g.ncync_server.revote_offline = AsyncMock()
    env.client.remove_mitm_button = AsyncMock()
    await env.session.close()
    await asyncio.wait_for(ran.wait(), 1)


async def test_a_bridge_ack_alone_does_not_claim_the_switch_moved(env, monkeypatch):
    sent = []

    async def capture(self, op, cmd, sub, payload, cb, lp):
        sent.append((op, payload, cb))

    monkeypatch.setattr(device_mod.CyncDevice, "send_command", capture)
    await env.switch.set_power(1)
    op, payload, cb = sent[0]
    assert (op, payload) == (0xD0, bytes([0x11, 0x02, 1, 0, 0]))
    await cb.callback()
    assert env.sent() == []


async def test_first_connect_keeps_a_switch_that_is_already_reachable(env):
    env.switch._online = True
    env.client.publish = AsyncMock()
    env.client.client = SimpleNamespace(subscribe=AsyncMock(side_effect=RuntimeError("stop here")))
    with pytest.raises(RuntimeError, match="stop here"):
        await env.client._run_session(1)
    env.client.pub_online.assert_awaited_once_with(30, True)
    assert len(env.sent()) == 1  # the state too: HA didn't know the entity when it was first published


async def test_it_is_a_light_so_its_cync_group_can_be_given_a_colour(env):
    env.client.client = SimpleNamespace(publish=AsyncMock())
    await env.client._publish_entity(env.switch, {"default_entity_id": "porch"}, "1-30")
    topic, payload = env.client.client.publish.await_args.args
    assert "/light/" in topic
    assert json.loads(payload)["supported_color_modes"] == ["color_temp", "rgb"]


async def test_its_state_is_unknown_until_it_reports(env):
    await env.client.parse_entity_state(env.switch.entities[0])
    await env.receive(OFF)
    assert env.sent() == [None, "OFF"]


async def test_its_own_report_keeps_the_colour_the_group_was_given(env):
    await env.client.update_rgb(env.switch, (255, 0, 0))
    await env.receive(ON)
    last = json.loads(env.client.pub_entity_state.await_args.args[1])
    assert last["state"] == "ON" and last["color"] == {"r": 255, "g": 0, "b": 0}


# its answers to the settings question, before and after it was set to control smart bulbs (2026-12-22)
OWN_LOAD = bytes.fromhex(
    "7e a1 00 00 00 fa 8e 20 00 8c b3 4c 1e 00 00 00 ea 11 02 1e 81 70 00 01 00 01 64 10 64" + " 00" * 12 + " 3d 7e")
SMART_BULBS = bytes.fromhex(
    "7e a4 00 00 00 fa 8e 20 00 3b 2a ee 1e 00 00 00 ea 11 02 1e 81 b0 00 01 00 01 64 10 64" + " 00" * 12 + " 45 7e")


@pytest_asyncio.fixture
async def smart(env):
    env.session.queue_id = b"\x00\x00\x00\x01"
    env.session.ask_for_mesh_info = AsyncMock()
    await env.session._handle_73_mesh_control(SMART_BULBS, b"\x00\x00\x00\x01", b"\x00\x00\x00", "t:")
    env.session.ask_for_mesh_info.assert_awaited_once()  # its rows were ignored before
    return env


async def test_controlling_smart_bulbs_its_status_rows_count_and_its_relay_does_not(smart):
    await smart.switch.handle_entity_update(own_row(0), from_pkt="0x83", bridge_ip="10.0.0.2")
    await smart.receive(ON)  # what it sent about 10 s after the bulbs were turned off
    assert smart.sent() == ["OFF"]
    await smart.switch.handle_entity_update(own_row(1), from_pkt="0x83", bridge_ip="10.0.0.2")
    assert smart.sent() == ["OFF", "ON"]


async def test_controlling_smart_bulbs_its_mesh_info_does_not_set_the_state(smart):
    await smart.receive(OWN_MESH_INFO)
    assert smart.session.node is smart.switch and smart.sent() == []


async def test_set_back_to_its_own_load_it_is_asked_for_its_state_again(smart):
    smart.session.write.reset_mock()
    await smart.receive(OWN_LOAD)
    assert asked(smart.session) == [STATE]
    await smart.switch.handle_entity_update(own_row(1), from_pkt="0x83", bridge_ip="10.0.0.2")
    assert smart.sent() == []
    await smart.receive(ANSWER_OFF)
    assert smart.sent() == ["OFF"]


async def test_the_same_settings_again_change_nothing(env):
    await env.receive(ON)
    env.session.write.reset_mock()
    await env.receive(OWN_LOAD)
    assert asked(env.session) == [] and env.switch.note_received is True
