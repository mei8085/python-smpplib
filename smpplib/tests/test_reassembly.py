# -*- coding: utf8 -*-
import struct

from mock import Mock, call
from pytest import raises

from smpplib import consts, exceptions
from smpplib.client import Client
from smpplib.reassembly import InboundReassembler, parse_concatenated_udh
from smpplib.smpp import make_pdu


class FakeClock(object):
    """Deterministic replacement for the reassembler time function."""

    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def concat8(reference, total_parts, part_number, payload):
    """Build a short message with an 8-bit reference concatenation UDH."""
    return b'\x05\x00\x03' + bytes(bytearray((
        reference, total_parts, part_number))) + payload


def concat16(reference, total_parts, part_number, payload):
    """Build a short message with a 16-bit reference concatenation UDH."""
    return b'\x06\x08\x04' + struct.pack('>H', reference) + bytes(
        bytearray((total_parts, part_number))) + payload


def make_deliver(client, short_message, source=b'111111', destination=b'222222',
                 udhi=True, sequence=1):
    pdu = make_pdu('deliver_sm', client=client)
    pdu.source_addr_ton = consts.SMPP_TON_INTL
    pdu.source_addr_npi = consts.SMPP_NPI_ISDN
    pdu.source_addr = source
    pdu.dest_addr_ton = consts.SMPP_TON_INTL
    pdu.dest_addr_npi = consts.SMPP_NPI_ISDN
    pdu.destination_addr = destination
    pdu.esm_class = consts.SMPP_GSMFEAT_UDHI if udhi else consts.SMPP_GSMFEAT_NONE
    pdu.short_message = short_message
    pdu.sm_length = len(short_message)
    pdu.sequence = sequence
    return pdu


def make_reassembler(**kwargs):
    kwargs.setdefault('time_func', FakeClock())
    return InboundReassembler(**kwargs), kwargs['time_func']


# --------------------------------------------------------------------------
# UDH parsing
# --------------------------------------------------------------------------

def test_parse_8bit_concatenated_udh():
    iei, reference, total, part, payload = parse_concatenated_udh(
        concat8(0x42, 3, 2, b'hello'))
    assert iei == consts.SMPP_UDHIEIE_CONCATENATED
    assert reference == 0x42
    assert total == 3
    assert part == 2
    assert payload == b'hello'


def test_parse_16bit_concatenated_udh():
    iei, reference, total, part, payload = parse_concatenated_udh(
        concat16(0x1234, 2, 1, b'hello'))
    assert iei == consts.SMPP_UDHIEIE_CONCATENATED16
    assert reference == 0x1234
    assert (total, part) == (2, 1)
    assert payload == b'hello'


def test_parse_udh_with_other_ie_before_concatenation():
    # Port addressing IE (0x05) followed by the concatenation IE (0x00).
    short_message = (
        b'\x0b'                      # UDHL = 11
        b'\x05\x04\x12\x34\x56\x78'  # 16-bit port addressing IE
        b'\x00\x03\x42\x02\x01'      # concatenation IE
        + b'payload'
    )
    iei, reference, total, part, payload = parse_concatenated_udh(short_message)
    assert iei == consts.SMPP_UDHIEIE_CONCATENATED
    assert (reference, total, part) == (0x42, 2, 1)
    assert payload == b'payload'


def test_parse_non_concatenated_udh_returns_none():
    port_only = b'\x06\x05\x04\x12\x34\x56\x78payload'
    assert parse_concatenated_udh(port_only) is None


def test_malformed_udh_cases():
    cases = (
        b'',                                   # empty message
        b'\x10\x00\x03\x42\x02\x01x',          # UDHL past end of message
        b'\x03\x00\x02x',                      # IE runs past end of UDH
        b'\x05\x00\x02\x42\x02x',              # concat IE with wrong length
        concat8(1, 0, 1, b'x'),                # zero total parts
        concat8(1, 2, 0, b'x'),                # zero part number
        concat8(1, 2, 3, b'x'),                # part number beyond total
    )
    for short_message in cases:
        with raises(exceptions.MalformedUDHError):
            parse_concatenated_udh(short_message)


# --------------------------------------------------------------------------
# Reassembly
# --------------------------------------------------------------------------

def test_out_of_order_parts_are_reassembled_once():
    reassembler, _ = make_reassembler()
    client = Client('localhost', 5679, allow_unknown_opt_params=True)

    pdu2 = make_deliver(client, concat8(7, 3, 2, b'BB'), sequence=2)
    pdu3 = make_deliver(client, concat8(7, 3, 3, b'CCC'), sequence=3)
    pdu1 = make_deliver(client, concat8(7, 3, 1, b'A'), sequence=1)

    assert reassembler.process(pdu2) is None
    assert reassembler.active_groups == 1
    assert reassembler.process(pdu3) is None
    delivered = reassembler.process(pdu1)

    assert delivered is pdu1
    assert delivered.short_message == b'ABBCCC'
    assert delivered.sm_length == 6
    assert delivered.reassembled is True
    assert delivered.reassembled_total_parts == 3
    assert delivered.reassembled_reference == 7
    # UDHI bit must be gone from the delivered message.
    assert not delivered.esm_class & consts.SMPP_GSMFEAT_UDHI
    # Group finished: all quota returned.
    assert reassembler.active_groups == 0
    assert reassembler.resident_bytes == 0


def test_fragments_are_buffered_until_complete():
    reassembler, _ = make_reassembler()
    client = Client('localhost', 5679, allow_unknown_opt_params=True)

    assert reassembler.process(
        make_deliver(client, concat8(1, 2, 1, b'12345'))) is None
    assert reassembler.active_groups == 1
    assert reassembler.resident_bytes == 5  # payload bytes only, UDH excluded


def test_plain_message_passes_through_untouched():
    reassembler, _ = make_reassembler()
    client = Client('localhost', 5679, allow_unknown_opt_params=True)
    pdu = make_deliver(client, b'just a message', udhi=False)

    assert reassembler.process(pdu) is pdu
    assert reassembler.active_groups == 0


def test_non_concatenated_udh_passes_through():
    reassembler, _ = make_reassembler()
    client = Client('localhost', 5679, allow_unknown_opt_params=True)
    pdu = make_deliver(
        client, b'\x06\x05\x04\x12\x34\x56\x78payload', udhi=True)

    assert reassembler.process(pdu) is pdu
    assert reassembler.active_groups == 0


def test_single_part_concatenated_message_delivered_immediately():
    reassembler, _ = make_reassembler()
    client = Client('localhost', 5679, allow_unknown_opt_params=True)
    pdu = make_deliver(client, concat8(9, 1, 1, b'solo'))

    delivered = reassembler.process(pdu)
    assert delivered is pdu
    assert delivered.short_message == b'solo'
    assert delivered.reassembled is True
    assert reassembler.active_groups == 0


def test_identical_duplicate_fragment_is_ignored():
    reassembler, _ = make_reassembler()
    client = Client('localhost', 5679, allow_unknown_opt_params=True)

    first = make_deliver(client, concat8(3, 2, 1, b'AAA'), sequence=1)
    duplicate = make_deliver(client, concat8(3, 2, 1, b'AAA'), sequence=2)

    assert reassembler.process(first) is None
    assert reassembler.process(duplicate) is None
    assert reassembler.active_groups == 1
    assert reassembler.resident_bytes == 3  # not counted twice

    delivered = reassembler.process(
        make_deliver(client, concat8(3, 2, 2, b'BB'), sequence=3))
    assert delivered.short_message == b'AAABB'


def test_conflicting_duplicate_fragment_fails_and_releases_quota():
    reassembler, _ = make_reassembler()
    client = Client('localhost', 5679, allow_unknown_opt_params=True)

    reassembler.process(make_deliver(client, concat8(3, 2, 1, b'AAA')))
    with raises(exceptions.ReassemblyConflictError):
        reassembler.process(
            make_deliver(client, concat8(3, 2, 1, b'XXX')))

    assert reassembler.active_groups == 0
    assert reassembler.resident_bytes == 0


def test_part_count_conflict_fails_and_releases_quota():
    reassembler, _ = make_reassembler()
    client = Client('localhost', 5679, allow_unknown_opt_params=True)

    reassembler.process(make_deliver(client, concat8(3, 3, 1, b'A')))
    with raises(exceptions.ReassemblyConflictError):
        reassembler.process(make_deliver(client, concat8(3, 2, 2, b'B')))

    assert reassembler.active_groups == 0
    assert reassembler.resident_bytes == 0


def test_groups_of_different_senders_are_isolated():
    reassembler, _ = make_reassembler()
    client = Client('localhost', 5679, allow_unknown_opt_params=True)

    reassembler.process(make_deliver(
        client, concat8(5, 2, 1, b'fromA-1'), source=b'AAAAAAAAA'))
    reassembler.process(make_deliver(
        client, concat8(5, 2, 1, b'fromB-1'), source=b'BBBBBBBBB'))
    assert reassembler.active_groups == 2

    delivered_b = reassembler.process(make_deliver(
        client, concat8(5, 2, 2, b'fromB-2'), source=b'BBBBBBBBB'))
    delivered_a = reassembler.process(make_deliver(
        client, concat8(5, 2, 2, b'fromA-2'), source=b'AAAAAAAAA'))

    assert delivered_b.short_message == b'fromB-1fromB-2'
    assert delivered_b.source_addr == b'BBBBBBBBB'
    assert delivered_a.short_message == b'fromA-1fromA-2'
    assert delivered_a.source_addr == b'AAAAAAAAA'
    assert reassembler.active_groups == 0


def test_16bit_reference_round_trip():
    reassembler, _ = make_reassembler()
    client = Client('localhost', 5679, allow_unknown_opt_params=True)

    assert reassembler.process(
        make_deliver(client, concat16(0xBEEF, 2, 1, b'hi-'))) is None
    delivered = reassembler.process(
        make_deliver(client, concat16(0xBEEF, 2, 2, b'there')))
    assert delivered.short_message == b'hi-there'
    assert delivered.reassembled_reference == 0xBEEF


def test_max_groups_quota():
    reassembler, clock = make_reassembler(max_groups=1)
    client = Client('localhost', 5679, allow_unknown_opt_params=True)

    reassembler.process(make_deliver(client, concat8(1, 2, 1, b'A')))
    with raises(exceptions.ReassemblyQuotaExceeded):
        reassembler.process(make_deliver(client, concat8(2, 2, 1, b'B')))

    # The rejected group was never created; the first one still completes.
    delivered = reassembler.process(
        make_deliver(client, concat8(1, 2, 2, b'AA')))
    assert delivered.short_message == b'AAA'

    # Quota is free again, so a new group is accepted.
    assert reassembler.process(
        make_deliver(client, concat8(2, 2, 1, b'B'))) is None


def test_max_bytes_quota_is_released_when_group_ends():
    reassembler, _ = make_reassembler(max_bytes=4)
    client = Client('localhost', 5679, allow_unknown_opt_params=True)

    with raises(exceptions.ReassemblyQuotaExceeded):
        reassembler.process(
            make_deliver(client, concat8(1, 2, 1, b'12345')))
    assert reassembler.active_groups == 0
    assert reassembler.resident_bytes == 0

    reassembler.process(make_deliver(client, concat8(1, 2, 1, b'12')))
    with raises(exceptions.ReassemblyQuotaExceeded):
        reassembler.process(
            make_deliver(client, concat8(1, 2, 2, b'345')))
    # Still only the first fragment's bytes are resident.
    assert reassembler.resident_bytes == 2

    delivered = reassembler.process(
        make_deliver(client, concat8(1, 2, 2, b'34')))
    assert delivered.short_message == b'1234'
    assert reassembler.resident_bytes == 0


def test_timeout_reported_by_sweep():
    reassembler, clock = make_reassembler(reassembly_timeout=10)
    client = Client('localhost', 5679, allow_unknown_opt_params=True)

    reassembler.process(make_deliver(client, concat8(1, 3, 1, b'A')))
    clock.advance(10)

    expired = reassembler.sweep()
    assert len(expired) == 1
    assert expired[0].total_parts == 3
    assert list(expired[0].parts) == [1]
    assert reassembler.active_groups == 0
    assert reassembler.resident_bytes == 0
    # A second sweep finds nothing.
    assert reassembler.sweep() == []


def test_late_fragment_of_expired_group_fails():
    reassembler, clock = make_reassembler(reassembly_timeout=10)
    client = Client('localhost', 5679, allow_unknown_opt_params=True)

    reassembler.process(make_deliver(client, concat8(1, 2, 1, b'A')))
    clock.advance(11)
    with raises(exceptions.ReassemblyTimeoutError):
        reassembler.process(make_deliver(client, concat8(1, 2, 2, b'B')))
    assert reassembler.active_groups == 0


def test_timeout_disabled_means_groups_never_expire():
    reassembler, clock = make_reassembler(reassembly_timeout=None)
    client = Client('localhost', 5679, allow_unknown_opt_params=True)

    reassembler.process(make_deliver(client, concat8(1, 2, 1, b'A')))
    clock.advance(10 ** 9)
    assert reassembler.sweep() == []
    assert reassembler.active_groups == 1


def test_invalid_constructor_arguments():
    with raises(ValueError):
        InboundReassembler(max_groups=0)
    with raises(ValueError):
        InboundReassembler(max_bytes=0)
    with raises(ValueError):
        InboundReassembler(reassembly_timeout=0)


# --------------------------------------------------------------------------
# Client integration
# --------------------------------------------------------------------------

def make_enabled_client(clock=None, **kwargs):
    kwargs.setdefault('reassembly_timeout', 300)
    client = Client('localhost', 5679, allow_unknown_opt_params=True,
                    inbound_reassembly=True, **kwargs)
    client.state = consts.SMPP_CLIENT_STATE_BOUND_TRX
    client.send_pdu = Mock()
    if clock is not None:
        client.reassembler.time_func = clock
    return client


def test_reassembly_disabled_keeps_legacy_behaviour():
    client = Client('localhost', 5679, allow_unknown_opt_params=True)
    assert client.reassembler is None
    client.state = consts.SMPP_CLIENT_STATE_BOUND_TRX
    client.send_pdu = Mock()
    handler = Mock()
    client.set_message_received_handler(handler)

    pdu = make_deliver(client, concat8(1, 2, 1, b'raw fragment'))
    client._message_received(pdu)

    # Every PDU is delivered independently, exactly as before.
    assert handler.mock_calls == [call(pdu=pdu)]
    assert client.send_pdu.call_count == 1


def test_client_buffers_fragments_and_delivers_message_once():
    client = make_enabled_client()
    delivered = []
    client.set_message_received_handler(lambda pdu: delivered.append(pdu))

    pdu1 = make_deliver(client, concat8(4, 2, 1, b'hello '), sequence=10)
    pdu2 = make_deliver(client, concat8(4, 2, 2, b'world'), sequence=11)

    client._message_received(pdu1)
    assert delivered == []  # incomplete, application sees nothing yet
    client._message_received(pdu2)

    assert len(delivered) == 1
    assert delivered[0].short_message == b'hello world'
    assert delivered[0].reassembled is True

    # Every deliver_sm still gets its own acknowledgement, in order.
    responses = client.send_pdu.call_args_list
    assert len(responses) == 2
    assert [c.args[0].sequence for c in responses] == [10, 11]
    assert all(c.args[0].command == 'deliver_sm_resp' for c in responses)


def test_client_plain_message_still_delivered_with_reassembly_enabled():
    client = make_enabled_client()
    handler = Mock()
    client.set_message_received_handler(handler)

    pdu = make_deliver(client, b'ordinary', udhi=False, sequence=7)
    client._message_received(pdu)

    assert handler.mock_calls == [call(pdu=pdu)]
    assert not getattr(handler.call_args[1]['pdu'], 'reassembled', False)


def test_client_reassembly_error_handler_receives_failure():
    client = make_enabled_client()
    error_handler = Mock()
    client.set_reassembly_error_handler(error_handler)
    client.set_message_received_handler(Mock())

    pdu = make_deliver(client, b'\x10broken', sequence=3)  # malformed UDH
    client._message_received(pdu)

    assert len(error_handler.call_args_list) == 1
    assert isinstance(error_handler.call_args[1]['error'],
                      exceptions.MalformedUDHError)
    # The bad PDU is still acknowledged so the SMSC does not retry forever.
    assert client.send_pdu.call_args[0][0].sequence == 3


def test_client_reassembly_error_raises_without_handler():
    client = make_enabled_client()
    client.set_message_received_handler(Mock())

    with raises(exceptions.MalformedUDHError):
        client._message_received(make_deliver(client, b'\x10broken'))


def test_client_reports_timeouts_on_next_pdu_and_via_expire_call():
    clock = FakeClock()
    client = make_enabled_client(clock=clock)
    error_handler = Mock()
    client.set_reassembly_error_handler(error_handler)
    client.set_message_received_handler(Mock())

    client._message_received(
        make_deliver(client, concat8(1, 2, 1, b'A'), sequence=1))
    clock.advance(301)

    # An unrelated complete message triggers the sweep first.
    other = make_deliver(client, b'ping', udhi=False, sequence=2)
    client._message_received(other)

    timeout_errors = [
        c[1]['error'] for c in error_handler.call_args_list
        if isinstance(c[1]['error'], exceptions.ReassemblyTimeoutError)
    ]
    assert len(timeout_errors) == 1
    assert client.reassembler.active_groups == 0

    # Explicit expiry call is a no-op once everything was swept.
    assert client.expire_reassembly_buffers() == []


def test_expire_reassembly_buffers_when_disabled_is_noop():
    client = Client('localhost', 5679, allow_unknown_opt_params=True)
    assert client.expire_reassembly_buffers() == []
