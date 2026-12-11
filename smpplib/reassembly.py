#
# smpplib -- SMPP Library for Python
# Copyright (c) 2005 Martynas Jocius <mjoc@akl.lt>
#
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation; either
# version 2.1 of the License, or (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public
# License along with this library; if not, write to the Free Software
# Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA

"""Inbound concatenated short message reassembly.

When the SMSC delivers a long SMS as several ``deliver_sm`` PDUs, every PDU
carries a User Data Header (UDH) describing which part of which message it is.
Without reassembly the application receives each fragment on its own.

The :class:`InboundReassembler` in this module buffers fragments and delivers
each logical message exactly once, once all of its parts have arrived.  It is
strictly opt-in: see the ``inbound_reassembly`` parameters of
:class:`smpplib.client.Client`.
"""

from collections import namedtuple

import six

from smpplib import consts, exceptions


# Result of an expired partial message.  ``key`` is the internal group key,
# ``parts`` maps received part numbers to their payloads, ``total_parts`` and
# ``deadline`` describe the incomplete group.
ExpiredMessage = namedtuple('ExpiredMessage', 'key parts total_parts deadline')


def parse_concatenated_udh(short_message):
    """Extract concatenation info from a short message's User Data Header.

    Only the concatenated short message information elements are understood:

    * IEI 0x00 -- 8-bit reference, IE data is 3 octets
      (reference, total parts, part number)
    * IEI 0x08 -- 16-bit reference, IE data is 4 octets
      (2-octet reference, total parts, part number)

    Other information elements (e.g. port addressing) may appear alongside the
    concatenation IE and are skipped.

    Returns ``None`` when the UDH contains no concatenation IE, otherwise a
    tuple ``(iei, reference, total_parts, part_number, payload)`` where
    ``payload`` is the short message with the whole UDH stripped.

    Raises :class:`smpplib.exceptions.MalformedUDHError` when the header
    cannot be parsed.
    """
    if not short_message:
        raise exceptions.MalformedUDHError('UDHI flag set but short message is empty')

    offset = 1 + six.indexbytes(short_message, 0)
    if offset > len(short_message):
        raise exceptions.MalformedUDHError(
            'UDH length byte exceeds short message size: %r' % (short_message,))

    pos = 1
    while pos < offset:
        if pos + 2 > offset:
            raise exceptions.MalformedUDHError(
                'Truncated information element header in UDH: %r' % (short_message,))
        iei = six.indexbytes(short_message, pos)
        ie_length = six.indexbytes(short_message, pos + 1)
        ie_data_start = pos + 2
        ie_data_end = ie_data_start + ie_length
        if ie_data_end > offset:
            raise exceptions.MalformedUDHError(
                'Information element (IEI 0x%02x) runs past the end of the UDH: %r'
                % (iei, short_message))

        if iei == consts.SMPP_UDHIEIE_CONCATENATED:
            if ie_length != 3 or ie_data_end > len(short_message):
                raise exceptions.MalformedUDHError(
                    'Malformed 8-bit concatenated information element: %r'
                    % (short_message,))
            reference = six.indexbytes(short_message, ie_data_start)
            total_parts = six.indexbytes(short_message, ie_data_start + 1)
            part_number = six.indexbytes(short_message, ie_data_start + 2)
            if total_parts == 0 or part_number == 0 or part_number > total_parts:
                raise exceptions.MalformedUDHError(
                    'Invalid part numbering (part %d of %d): %r'
                    % (part_number, total_parts, short_message))
            return (consts.SMPP_UDHIEIE_CONCATENATED, reference,
                    total_parts, part_number, short_message[offset:])

        if iei == consts.SMPP_UDHIEIE_CONCATENATED16:
            if ie_length != 4 or ie_data_end > len(short_message):
                raise exceptions.MalformedUDHError(
                    'Malformed 16-bit concatenated information element: %r'
                    % (short_message,))
            reference = (six.indexbytes(short_message, ie_data_start) << 8 |
                         six.indexbytes(short_message, ie_data_start + 1))
            total_parts = six.indexbytes(short_message, ie_data_start + 2)
            part_number = six.indexbytes(short_message, ie_data_start + 3)
            if total_parts == 0 or part_number == 0 or part_number > total_parts:
                raise exceptions.MalformedUDHError(
                    'Invalid part numbering (part %d of %d): %r'
                    % (part_number, total_parts, short_message))
            return (consts.SMPP_UDHIEIE_CONCATENATED16, reference,
                    total_parts, part_number, short_message[offset:])

        pos = ie_data_end

    return None


class _PartialMessage(object):
    """A single logical message whose fragments are still arriving."""

    def __init__(self, total_parts, deadline):
        self.total_parts = total_parts
        self.deadline = deadline
        # part number -> payload bytes
        self.parts = {}
        # size of the buffered payload bytes, without the UDH
        self.byte_count = 0


class InboundReassembler(object):
    """Buffers inbound fragmented messages until they are complete.

    The amount of state kept on behalf of a peer is bounded by two independent
    caller-controlled quotas:

    * ``max_groups`` is the maximum number of messages that may be incomplete
      at any point in time (one group per source message).
    * ``max_bytes`` is the maximum total number of payload bytes (UDH stripped)
      that may be resident across all partial messages.

    Both quotas are released as soon as a group ends: when the message is
    delivered complete, when conflicting fragments invalidate it, or when it
    expires.

    ``reassembly_timeout`` bounds how long an incomplete message is kept.
    Expired groups are reported through :meth:`sweep` (which the Client calls
    before processing every PDU) and also when another fragment of the very
    same group arrives.  ``None`` disables timeouts.

    Groups are isolated by the full source address tuple (TON, NPI and
    address), the destination address and the message reference, so fragments
    of different senders can never be mixed.
    """

    def __init__(self, max_groups=100, max_bytes=102400,
                 reassembly_timeout=300, time_func=None):
        if max_groups < 1:
            raise ValueError('max_groups must be a positive integer')
        if max_bytes < 1:
            raise ValueError('max_bytes must be a positive integer')
        if reassembly_timeout is not None and reassembly_timeout <= 0:
            raise ValueError('reassembly_timeout must be positive or None')

        self.max_groups = max_groups
        self.max_bytes = max_bytes
        self.reassembly_timeout = reassembly_timeout
        self.time_func = time_func or _default_time_func

        self._groups = {}
        self._resident_bytes = 0

    @property
    def active_groups(self):
        """Number of messages currently waiting for more fragments."""
        return len(self._groups)

    @property
    def resident_bytes(self):
        """Payload bytes currently buffered across all partial messages."""
        return self._resident_bytes

    def _group_key(self, pdu, iei, reference):
        return (
            getattr(pdu, 'source_addr_ton', None),
            getattr(pdu, 'source_addr_npi', None),
            getattr(pdu, 'source_addr', None),
            getattr(pdu, 'destination_addr', None),
            iei,
            reference,
        )

    def _remove_group(self, key):
        """Drop a group and release its quota."""
        group = self._groups.pop(key)
        self._resident_bytes -= group.byte_count

    def sweep(self):
        """Remove and return every group past its deadline.

        Returns a list of :class:`ExpiredMessage` instances, oldest deadline
        first.
        """
        now = self.time_func()
        expired = [
            (key, group) for key, group in self._groups.items()
            if group.deadline is not None and group.deadline <= now
        ]
        expired.sort(key=lambda item: item[1].deadline)
        result = []
        for key, group in expired:
            self._remove_group(key)
            result.append(ExpiredMessage(
                key=key,
                parts=dict(group.parts),
                total_parts=group.total_parts,
                deadline=group.deadline,
            ))
        return result

    def process(self, pdu):
        """Process an inbound ``deliver_sm`` PDU.

        Returns the PDU that should be handed to the application:

        * a plain, unfragmented PDU is returned untouched;
        * a fragment that does not complete a message returns ``None`` (the
          fragment has been buffered, nothing is to be delivered);
        * the final fragment of a message returns a reassembled PDU: its
          ``short_message`` is the concatenated payload, ``esm_class`` has the
          UDHI feature bit cleared and ``sm_length`` is updated.

        Malformed headers, conflicting duplicate fragments, quota violations
        and expired groups raise the matching subclass of
        :class:`smpplib.exceptions.ReassemblyError`.
        """
        esm_class = getattr(pdu, 'esm_class', None) or 0
        if not esm_class & consts.SMPP_GSMFEAT_UDHI:
            # Unfragmented message (or a UDH the SMSC did not flag): keep the
            # legacy delivery path exactly as before.
            return pdu

        parsed = parse_concatenated_udh(pdu.short_message)
        if parsed is None:
            # UDHI set but the header carries no concatenation IE (e.g. pure
            # port addressing). Nothing to reassemble, deliver as-is.
            return pdu

        iei, reference, total_parts, part_number, payload = parsed
        key = self._group_key(pdu, iei, reference)

        group = self._groups.get(key)
        if group is not None and group.deadline is not None \
                and group.deadline <= self.time_func():
            self._remove_group(key)
            raise exceptions.ReassemblyTimeoutError(
                'Fragment %s arrived after the reassembly deadline' % (key,))

        if group is None:
            if len(self._groups) >= self.max_groups:
                raise exceptions.ReassemblyQuotaExceeded(
                    'Maximum number of partial messages (%d) reached'
                    % self.max_groups)
            if self._resident_bytes + len(payload) > self.max_bytes:
                raise exceptions.ReassemblyQuotaExceeded(
                    'Buffering %d more bytes would exceed the %d byte quota'
                    % (len(payload), self.max_bytes))

            deadline = None
            if self.reassembly_timeout is not None:
                deadline = self.time_func() + self.reassembly_timeout
            group = _PartialMessage(total_parts, deadline)
            self._groups[key] = group
        else:
            if group.total_parts != total_parts:
                # The group is corrupted beyond recovery: discard it and give
                # the conflicting fragment a clean failure result.
                self._remove_group(key)
                raise exceptions.ReassemblyConflictError(
                    'Part count conflict for %s: %d != %d'
                    % (key, group.total_parts, total_parts))

            if part_number in group.parts:
                if group.parts[part_number] == payload:
                    # Exact retransmission of an already buffered fragment,
                    # e.g. after an SMSC retry. Keep the single-delivery
                    # guarantee and stay silent.
                    return None
                self._remove_group(key)
                raise exceptions.ReassemblyConflictError(
                    'Conflicting payload for part %d of %s' % (part_number, key))

            if self._resident_bytes + len(payload) > self.max_bytes:
                raise exceptions.ReassemblyQuotaExceeded(
                    'Buffering %d more bytes would exceed the %d byte quota'
                    % (len(payload), self.max_bytes))

        group.parts[part_number] = payload
        group.byte_count += len(payload)
        self._resident_bytes += len(payload)

        if len(group.parts) < group.total_parts:
            return None

        # All fragments present (they may have arrived in any order).
        ordered = b''.join(
            group.parts[number]
            for number in sorted(six.iterkeys(group.parts))
        )
        self._remove_group(key)

        pdu.short_message = ordered
        pdu.sm_length = len(ordered)
        pdu.esm_class = esm_class & ~consts.SMPP_GSMFEAT_UDHI
        pdu.reassembled = True
        pdu.reassembled_total_parts = total_parts
        pdu.reassembled_reference = reference
        return pdu


try:
    # Monotonic clocks are immune to wall-clock adjustments and exist on all
    # supported Python 3 versions.
    from time import monotonic as _default_time_func
except ImportError:  # pragma: no cover - Python 2.7 fallback
    from time import time as _default_time_func
