`python-smpplib`
================

[![Version](https://img.shields.io/pypi/v/smpplib.svg?style=flat)](https://pypi.org/project/smpplib/#history)
[![Python versions](https://img.shields.io/pypi/pyversions/smpplib.svg?style=flat)](https://pypi.org/project/smpplib/)
[![PyPI downloads](https://img.shields.io/pypi/dm/smpplib.svg?style=flat)](https://pypi.org/project/smpplib/#files)
![License](https://img.shields.io/pypi/l/smpplib.svg?style=flat)
[![CircleCI](https://circleci.com/gh/python-smpplib/python-smpplib.svg?style=svg)](https://circleci.com/gh/python-smpplib/python-smpplib)

SMPP library for Python. Forked from [Google Code](https://code.google.com/p/smpplib/).

Example:

```python
import logging
import sys

import smpplib.gsm
import smpplib.client
import smpplib.consts

# if you want to know what's happening
logging.basicConfig(level='DEBUG')

# Two parts, UCS2, SMS with UDH
parts, encoding_flag, msg_type_flag = smpplib.gsm.make_parts(u'Привет мир!\n'*10)

client = smpplib.client.Client('example.com', SOMEPORTNUMBER, allow_unknown_opt_params=True)

# Print when obtain message_id
client.set_message_sent_handler(
    lambda pdu: sys.stdout.write('sent {} {}\n'.format(pdu.sequence, pdu.message_id)))
client.set_message_received_handler(
    lambda pdu: sys.stdout.write('delivered {}\n'.format(pdu.receipted_message_id)))

client.connect()
client.bind_transceiver(system_id='login', password='secret')

for part in parts:
    pdu = client.send_message(
        source_addr_ton=smpplib.consts.SMPP_TON_INTL,
        #source_addr_npi=smpplib.consts.SMPP_NPI_ISDN,
        # Make sure it is a byte string, not unicode:
        source_addr='SENDERPHONENUM',

        dest_addr_ton=smpplib.consts.SMPP_TON_INTL,
        #dest_addr_npi=smpplib.consts.SMPP_NPI_ISDN,
        # Make sure thease two params are byte strings, not unicode:
        destination_addr='PHONENUMBER',
        short_message=part,

        data_coding=encoding_flag,
        esm_class=msg_type_flag,
        registered_delivery=True,
    )
    print(pdu.sequence)
    
# Enters a loop, waiting for incoming PDUs
client.listen()
```
You also may want to listen in a thread:
```python
from threading import Thread
t = Thread(target=client.listen)
t.start()
```
**Note:** When listening, the client will automatically send an `enquire_link` command when the socket timeouts. You may override that behavior by passing `auto_send_enquire_link=False` as an argument to `listen()`. In that case, `socket.timeout` exceptions will bubble up.

The client supports setting a custom generator that produces sequence numbers for the PDU packages. Per default a simple in memory generator is used which in conclusion is reset on (re)instantiation of the client, e.g. by an application restart. If you want to keep the sequence number to be persisted across restarts you can implement your own storage backed generator.

Example:

```python
import smpplib.client

import mymodule

generator = mymodule.PersistentSequenceGenerator()
client = smpplib.client.Client('example.com', SOMEPORTNUMBER, sequence_generator=generator)
...
```

Inbound message reassembly
---------------------------

Long inbound SMS are split by the SMSC into several `deliver_sm` PDUs carrying
a User Data Header (UDH). By default each PDU is handed to the
`message_received_handler` independently, as in previous versions. Pass
`inbound_reassembly=True` to the `Client` to buffer those fragments and
deliver each logical message exactly once, even when its parts arrive out of
order:

```python
client = smpplib.client.Client(
    'example.com', SOMEPORTNUMBER,
    allow_unknown_opt_params=True,
    inbound_reassembly=True,
    # Optional quotas and timing (defaults shown):
    reassembly_max_groups=100,    # max incomplete messages held at once
    reassembly_max_bytes=102400,  # max payload bytes buffered in total
    reassembly_timeout=300,       # seconds before an incomplete message expires
)
```

The amount of buffered state is bounded by both quotas at the same time; both
are released as soon as a message group ends (completed, invalidated or
expired). Fragment groups are isolated by the full source address, destination
address and message reference, so fragments from different senders can never
be mixed. The reassembled PDU is delivered with the concatenated payload in
`short_message`, the UDHI bit cleared from `esm_class`, and `reassembled` set
to `True`. Plain, unfragmented messages keep their previous behaviour.

Each failure mode has its own exception under `smpplib.exceptions`:

* `MalformedUDHError` — a PDU flagged UDHI carries an unparseable concat header;
* `ReassemblyConflictError` — a repeated part number arrives with different
  content, or fragments disagree on the number of parts;
* `ReassemblyTimeoutError` — not all fragments arrived before the deadline;
* `ReassemblyQuotaExceeded` — storing a fragment would exceed a quota.

By default these errors are raised. Register a handler if you prefer to log
them instead (the offending `deliver_sm` is always acknowledged regardless):

```python
client.set_reassembly_error_handler(lambda error: logger.warning('%s', error))
```

Expired messages are reported automatically when the next PDU is processed. On
an idle connection call `client.expire_reassembly_buffers()` explicitly to run
the same sweep without waiting for traffic. Set `reassembly_timeout=None` to
keep incomplete messages indefinitely.

