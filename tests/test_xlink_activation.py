"""XLink activation (0x03): the first packet a factory-reset Wi-Fi device sends.

Captured from a GE Cync plug (deviceType 68, fw 1.0.386) on 2026-12-06. Until it is answered the device retries every
15 s and never logs in, so it stays offline after an offline (BLE) provisioning. Answered with the reply below, the plug
stored the id + auth code and sent its 0x23 login with them 80 ms later.
"""

from types import SimpleNamespace

import pytest
import pytest_asyncio

from cync_lan import server as server_mod
from cync_lan.devices import handlers as handlers_mod
from cync_lan.devices.session import CyncTCPSession
from cync_lan.packet import PacketBuilder
from cync_lan.packet.framer import PacketFramer
from cync_lan.structs import GlobalObject

g = GlobalObject()

ACTIVATE = bytes.fromhex(
    "03 00 00 00 32 03 00 06 78 6d eb a2 15 cf 01 28 92 01 00 1c 00 20"
    + b"C71020D79B21108B15C484C7CF52D29E".hex()
    + "00"
)
# the reply the plug accepted on hardware
ACCEPTED_REPLY = bytes.fromhex("08 00 00 00 17 00 4a 3c 11 e7 00 10") + b"44746A4F271EE2A0"
# ...and the login it sent straight after
LOGIN = bytes.fromhex("23 00 00 00 1a 03 4a 3c 11 e7 00 10") + b"44746A4F271EE2A0" + bytes.fromhex("00 00 3c")


def test_reply_matches_the_one_the_device_accepted():
    assert PacketBuilder.build_03_ack(bytes.fromhex("4a3c11e7"), b"44746A4F271EE2A0") == ACCEPTED_REPLY


def test_login_echoes_the_assigned_id_and_auth():
    # what the 0x23 handler takes as queue_id is exactly the id we assigned
    assert LOGIN[6:10] == ACCEPTED_REPLY[6:10]
    assert LOGIN[12:28] == ACCEPTED_REPLY[12:28]


@pytest.mark.parametrize("auth", [b"short", b"0123456789ABCDE\x00", "ÄBCDEFGHIJKLMNO".encode("latin-1")])
def test_reply_rejects_bad_auth(auth):
    with pytest.raises(ValueError):
        PacketBuilder.build_03_ack(bytes(4), auth)


def test_framer_keeps_the_activation_request():
    f = PacketFramer()
    assert f.feed(ACTIVATE + LOGIN) == [ACTIVATE, LOGIN]
    assert f.dropped_bytes == 0


class FakeReader:
    def feed_eof(self):
        pass


class FakeWriter:
    def close(self):
        pass

    async def wait_closed(self):
        pass


@pytest_asyncio.fixture
async def sess(monkeypatch):
    server_mod.nCyncServer._instance = None
    srv = server_mod.nCyncServer({})
    g.ncync_server = srv
    g.mqtt_client = None
    s = CyncTCPSession(FakeReader(), FakeWriter(), "10.0.0.9")
    srv.tcp_connections["10.0.0.9"] = s
    srv.tcp_conn_attempts["10.0.0.9"] = 1
    s.allowed_to_connect = True
    s.sent = []

    async def write(data, broadcast=False):
        s.sent.append(data)

    s.write = write
    return s


async def test_activation_is_answered(sess):
    await sess.parse_packet(ACTIVATE)
    assert len(sess.sent) == 1
    reply = sess.sent[0]
    assert reply[0] == 0x08 and reply[1:5] == (23).to_bytes(4, "big")
    assert reply[5] == 0x00  # success
    assert reply[6:10] != bytes(4) and reply[6] < 0x80
    assert reply[10:12] == b"\x00\x10"
    auth = reply[12:28]
    assert len(auth) == 16 and auth.isascii() and b"\x00" not in auth


async def test_activation_avoids_ids_in_use(sess, monkeypatch):
    taken = bytes.fromhex("26d6357a")
    g.ncync_server.tcp_connections["10.0.0.1"] = SimpleNamespace(queue_id=taken)
    ids = iter([taken, bytes(4), bytes.fromhex("4a3c11e7")])
    monkeypatch.setattr(handlers_mod.secrets, "token_bytes", lambda n: next(ids, b"\x41" * n))  # token_hex() uses token_bytes() too
    await sess.parse_packet(ACTIVATE)
    assert sess.sent[0][6:10] == bytes.fromhex("4a3c11e7")


async def test_mitm_mode_leaves_activation_to_the_cloud(sess):
    sess.mitm_mode = True
    await sess.parse_packet(ACTIVATE)
    assert sess.sent == []
