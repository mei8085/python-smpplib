"""Regression tests for resilient, framing-correct PDU reception.

These tests drive ``Client.read_pdu`` with a scripted socket double so that
receive timeouts and connection EOF can be injected deterministically.
"""

import socket
import struct

import pytest

from smpplib import command_codes, consts, exceptions
from smpplib.client import Client
from smpplib.smpp import make_pdu


class ScriptedSocket(object):
    """Socket double replaying a script of ``recv`` results.

    Each script item is either ``bytes`` (returned, truncated to the
    requested ``size`` like a real socket) or an exception instance (raised
    by the next ``recv`` call).  An exhausted script simulates the peer
    closing the connection (``recv`` returns ``b""``).
    """

    def __init__(self, script=()):
        self._script = list(script)
        self.recv_sizes = []
        self.sent = bytearray()
        self.closed = False
        self.timeout = None

    def settimeout(self, value):
        self.timeout = value

    def gettimeout(self):
        return self.timeout

    def sendall(self, data):
        self.sent.extend(data)

    def recv(self, size=-1):
        self.recv_sizes.append(size)
        if not self._script:
            return b""
        item = self._script.pop(0)
        if isinstance(item, BaseException):
            raise item
        if size is not None and size > 0:
            return item[:size]
        return item

    def close(self):
        self.closed = True

    def connect(self, address):
        pass


def make_client(sock=None, **kwargs):
    client = Client("localhost", 5679, timeout=0.1, **kwargs)
    if sock is not None:
        client._socket = sock
    return client


def pdu_bytes(command, sequence, **kwargs):
    """Generate a raw PDU with an explicit sequence number."""
    pdu = make_pdu(command, **kwargs)
    pdu.sequence = sequence
    return pdu.generate()


def test_timeout_mid_header_keeps_progress_and_resumes():
    raw = pdu_bytes("enquire_link_resp", sequence=11)
    sock = ScriptedSocket([raw[:5], socket.timeout(), raw[5:]])
    client = make_client(sock)

    with pytest.raises(socket.timeout):
        client.read_pdu()

    # An incomplete command must not touch the connection state.
    assert client.state == consts.SMPP_CLIENT_STATE_CLOSED

    pdu = client.read_pdu()

    assert pdu.command == "enquire_link_resp"
    assert pdu.sequence == 11


def test_timeout_mid_body_keeps_progress_and_resumes():
    raw = pdu_bytes("bind_transceiver_resp", sequence=7, system_id="smsc")
    # The fixed header is 16 bytes; split inside the body.
    cut = 16 + 2
    assert raw[4:8] == struct.pack(">L", command_codes.get_command_code(
        "bind_transceiver_resp"))

    sock = ScriptedSocket([raw[:cut], socket.timeout(), raw[cut:]])
    client = make_client(sock)
    client.state = consts.SMPP_CLIENT_STATE_OPEN

    with pytest.raises(socket.timeout):
        client.read_pdu()
    assert client.state == consts.SMPP_CLIENT_STATE_OPEN

    pdu = client.read_pdu()
    assert pdu.command == "bind_transceiver_resp"
    assert pdu.sequence == 7
    assert pdu.system_id == b"smsc"
    # Once the whole response is complete and successful, state advances.
    assert client.state == consts.SMPP_CLIENT_STATE_BOUND_TRX


def test_timeout_right_after_length_header_resumes_body():
    raw = pdu_bytes("enquire_link_resp", sequence=3)
    sock = ScriptedSocket([raw[:4], socket.timeout(), raw[4:]])
    client = make_client(sock)

    with pytest.raises(socket.timeout):
        client.read_pdu()

    pdu = client.read_pdu()
    assert pdu.command == "enquire_link_resp"
    assert pdu.sequence == 3


def test_timeout_with_no_bytes_then_full_pdu():
    raw = pdu_bytes("enquire_link_resp", sequence=21)
    sock = ScriptedSocket([socket.timeout(), raw])
    client = make_client(sock)

    with pytest.raises(socket.timeout):
        client.read_pdu()
    assert client._recv_buffer == b""

    pdu = client.read_pdu()
    assert pdu.command == "enquire_link_resp"
    assert pdu.sequence == 21


def test_bind_timeout_keeps_progress_and_later_read_completes_bind():
    raw = pdu_bytes("bind_transceiver_resp", sequence=42, system_id="smsc")
    cut = 10
    sock = ScriptedSocket([raw[:cut], socket.timeout(), raw[cut:]])
    client = make_client(sock)
    client.state = consts.SMPP_CLIENT_STATE_OPEN

    # _bind() turns a read timeout into the library ConnectionError, but the
    # partial bind response remains buffered on the client.
    with pytest.raises(exceptions.ConnectionError):
        client.bind_transceiver(system_id="esme", password="secret")
    assert client.state == consts.SMPP_CLIENT_STATE_OPEN

    # A later read completes the original bind response and applies state.
    resp = client.read_pdu()
    assert resp.command == "bind_transceiver_resp"
    assert resp.sequence == 42
    assert client.state == consts.SMPP_CLIENT_STATE_BOUND_TRX


def test_repeated_timeouts_keep_accumulating():
    raw = pdu_bytes("enquire_link_resp", sequence=12)
    sock = ScriptedSocket([
        raw[:2],
        socket.timeout(),
        raw[2:9],
        socket.timeout(),
        raw[9:],
    ])
    client = make_client(sock)

    with pytest.raises(socket.timeout):
        client.read_pdu()
    with pytest.raises(socket.timeout):
        client.read_pdu()

    pdu = client.read_pdu()
    assert pdu.sequence == 12


def test_eof_while_pdu_incomplete_raises_clear_truncation_error():
    raw = pdu_bytes("enquire_link_resp", sequence=9)
    sock = ScriptedSocket([raw[:8], b""])
    client = make_client(sock)

    with pytest.raises(exceptions.ConnectionError) as exc_info:
        client.read_pdu()

    assert isinstance(exc_info.value, exceptions.IncompletePDUError)
    message = str(exc_info.value).lower()
    assert "clos" in message or "truncat" in message or "incomplete" in message


def test_eof_without_any_bytes_raises_connection_error():
    sock = ScriptedSocket([])
    client = make_client(sock)

    with pytest.raises(exceptions.ConnectionError):
        client.read_pdu()


@pytest.mark.parametrize("partial_header", [b"\x00", b"\x00\x00", b"\x00\x00\x00"])
def test_eof_after_partial_length_header_is_truncation(partial_header):
    sock = ScriptedSocket([partial_header, b""])
    client = make_client(sock)

    with pytest.raises(exceptions.IncompletePDUError) as exc_info:
        client.read_pdu()
    assert "header" in str(exc_info.value).lower()
    # The descriptive alias names the same exception type.
    assert exc_info.value.__class__ is exceptions.TruncatedPDUError


def test_truncation_error_is_a_connection_error():
    assert issubclass(exceptions.IncompletePDUError, exceptions.ConnectionError)
    assert exceptions.TruncatedPDUError is exceptions.IncompletePDUError


def test_partial_bind_response_eof_does_not_change_state():
    raw = pdu_bytes("bind_transceiver_resp", sequence=5, system_id="smsc")
    sock = ScriptedSocket([raw[:12], b""])
    client = make_client(sock)
    client.state = consts.SMPP_CLIENT_STATE_OPEN

    with pytest.raises(exceptions.IncompletePDUError):
        client.read_pdu()

    assert client.state == consts.SMPP_CLIENT_STATE_OPEN


def test_error_bind_response_does_not_change_state():
    raw = pdu_bytes(
        "bind_transceiver_resp",
        sequence=5,
        status=consts.SMPP_ESME_RBINDFAIL,
    )
    sock = ScriptedSocket([raw])
    client = make_client(sock)
    client.state = consts.SMPP_CLIENT_STATE_OPEN

    pdu = client.read_pdu()

    assert pdu.is_error()
    assert client.state == consts.SMPP_CLIENT_STATE_OPEN


def test_consecutive_pdus_delivered_once_in_sequence_order():
    raw_one = pdu_bytes("enquire_link_resp", sequence=1)
    raw_two = pdu_bytes("enquire_link_resp", sequence=2)
    stream = raw_one + raw_two
    # Both PDUs arrive coalesced in a single recv.
    sock = ScriptedSocket([stream])
    client = make_client(sock)

    first = client.read_pdu()
    second = client.read_pdu()

    assert (first.command, first.sequence) == ("enquire_link_resp", 1)
    assert (second.command, second.sequence) == ("enquire_link_resp", 2)
    # Framing split the coalesced chunk without another socket read.
    assert len(sock.recv_sizes) == 1

    # The stream is exhausted; the next read reports the closed connection.
    with pytest.raises(exceptions.ConnectionError):
        client.read_pdu()


def test_consecutive_fragmented_pdus_framed_without_crossing():
    raw_one = pdu_bytes("enquire_link_resp", sequence=42)
    raw_two = pdu_bytes("enquire_link_resp", sequence=43)
    stream = raw_one + raw_two
    sock = ScriptedSocket([stream[:10], stream[10:20], stream[20:]])
    client = make_client(sock)

    sequences = [client.read_pdu().sequence for _ in range(2)]

    assert sequences == [42, 43]


@pytest.mark.parametrize("bad_length", [0, 1, 4, 15, 0xFFFFFFFF])
def test_illegal_length_rejected_without_unbounded_reception(bad_length):
    header = struct.pack(">L", bad_length) + b"\x00" * 12
    sock = ScriptedSocket([header])
    client = make_client(sock)

    with pytest.raises(exceptions.PDUError):
        client.read_pdu()

    # Rejected right after the length header: no body-sized read loop.
    assert len(sock.recv_sizes) == 1
    # Every recv requests a bounded chunk, never the declared length.
    assert all(size <= Client.RECV_CHUNK_SIZE for size in sock.recv_sizes)


def test_oversized_but_plausible_length_rejected_by_cap():
    # Declared length above the configured cap must fail fast.
    sock = ScriptedSocket([struct.pack(">L", 2 * 1024 * 1024) + b"\x00" * 12])
    client = make_client(sock, max_pdu_length=1024 * 1024)

    with pytest.raises(exceptions.PDUError):
        client.read_pdu()
    assert len(sock.recv_sizes) == 1


def test_socket_error_mapped_to_connection_error():
    sock = ScriptedSocket([ConnectionResetError("reset by peer")])
    client = make_client(sock)

    with pytest.raises(exceptions.ConnectionError):
        client.read_pdu()


def test_connect_resets_stale_receive_buffer():
    sock = ScriptedSocket()
    client = make_client()
    client._create_socket = lambda: sock
    client._recv_buffer = b"stale partial frame"

    client.connect()

    assert client._recv_buffer == b""
    assert client.state == consts.SMPP_CLIENT_STATE_OPEN


def test_read_once_resumes_fragmented_deliver_sm_and_dispatches_once():
    cut = 24
    sock = ScriptedSocket()
    client = make_client(sock)
    client.state = consts.SMPP_CLIENT_STATE_BOUND_TRX

    deliver = make_pdu(
        "deliver_sm",
        client=client,
        source_addr_ton=consts.SMPP_TON_INTL,
        source_addr="1234",
        dest_addr_ton=consts.SMPP_TON_INTL,
        destination_addr="5678",
        short_message=b"hello",
    )
    deliver.sequence = 100
    raw = deliver.generate()

    sock._script = [raw[:cut], socket.timeout(), raw[cut:]]

    received = []
    client.set_message_received_handler(lambda pdu: received.append(pdu))

    # First read hits a timeout mid-PDU; read_once sends a keepalive and
    # returns without delivering anything.
    client.read_once()
    assert received == []

    # The next read completes the original deliver_sm and dispatches it once.
    client.read_once()
    assert len(received) == 1
    assert received[0].command == "deliver_sm"
    assert received[0].sequence == 100

    # Outgoing stream: the timeout path sent an enquire_link (16 bytes),
    # and dispatch sent a deliver_sm_resp echoing the original sequence.
    sent = bytes(sock.sent)
    assert struct.unpack(">L", sent[:4])[0] == 16
    assert struct.unpack(">L", sent[4:8])[0] == \
        command_codes.get_command_code("enquire_link")

    resp = sent[16:]
    assert struct.unpack(">L", resp[:4])[0] == len(resp)
    assert struct.unpack(">L", resp[4:8])[0] == \
        command_codes.get_command_code("deliver_sm_resp")
    assert struct.unpack(">L", resp[12:16])[0] == 100


def test_poll_drains_coalesced_buffered_pdus():
    a, b = socket.socketpair()
    try:
        a.settimeout(2)
        client = Client("localhost", 1)
        client._socket = a

        raw_one = pdu_bytes("enquire_link_resp", sequence=1)
        raw_two = pdu_bytes("enquire_link_resp", sequence=2)
        # Both PDUs are already in the socket receive buffer.
        b.sendall(raw_one + raw_two)

        client.poll()

        # Both coalesced PDUs were consumed (one delivery each).
        assert client._recv_buffer == b""
    finally:
        a.close()
        b.close()


def test_real_socketpair_coalesced_pdus_and_eof():
    a, b = socket.socketpair()
    try:
        a.settimeout(2)
        client = Client("localhost", 1)
        client._socket = a

        raw_one = pdu_bytes("enquire_link_resp", sequence=1)
        raw_two = pdu_bytes("enquire_link_resp", sequence=2)
        b.sendall(raw_one + raw_two)
        b.close()

        first = client.read_pdu()
        second = client.read_pdu()
        assert [first.sequence, second.sequence] == [1, 2]

        with pytest.raises(exceptions.ConnectionError):
            client.read_pdu()
    finally:
        a.close()
        b.close()


def test_real_socketpair_eof_mid_pdu_is_truncation_error():
    a, b = socket.socketpair()
    try:
        a.settimeout(2)
        client = Client("localhost", 1)
        client._socket = a

        raw = pdu_bytes("enquire_link_resp", sequence=1)
        b.sendall(raw[:7])
        b.close()

        with pytest.raises(exceptions.IncompletePDUError):
            client.read_pdu()
    finally:
        a.close()
        b.close()
