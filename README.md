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

Optional (TLV) parameters
------------------------

Optional parameters are parsed as tag/length/value triplets with strict
boundaries.  The parser never reads past the end of the PDU declared in the
16-byte header, and a known fixed-size parameter (for example an integer TLV
such as `source_port`, declared with `size=2`, or the 3-byte
`network_error_code`) must carry exactly the length declared by its
`Param`; a zero-length `flag` TLV (such as `alert_on_message_delivery`) is
accepted as a presence indicator.  When a PDU is corrupted the parser
raises `smpplib.exceptions.OptionalParameterError` for the **first**
offending TLV, exposing:

* `tag` -- the TLV tag code (an `int`, or `None` if even the tag bytes were
  truncated);
* `offset` (also available as `position`) -- the zero-based offset of the tag
  inside the complete PDU;
* `length` -- the TLV declared value length;
* `expected_length` -- the length required by the parameter declaration.

Two reception policies are available for unknown tags:

* **Strict reception (default).** Unknown tags are rejected with
  `OptionalParameterError` (which is also an `UnknownCommandError` for
  backwards compatibility).  Pass `strict_optional_params=True` (or
  `strict=True`) to force this policy even when compatibility skipping is
  enabled.
* **Compatibility reception.** Construct the client (or the command/`parse_pdu`
  call) with `allow_unknown_opt_params=True`.  Unknown TLVs are skipped, but
  only when their 4-byte header and their whole declared value are present
  inside the PDU; a truncated or out-of-bounds unknown TLV still raises
  `OptionalParameterError`.  Known TLVs and the boundary/length checks behave
  identically in both modes, so legal parameters following a skipped unknown
  TLV keep their correct values.

```python
from smpplib import exceptions, smpp

try:
    pdu = smpp.parse_pdu(raw_pdu)  # strict boundary checking by default
except exceptions.OptionalParameterError as err:
    print('bad tag 0x%04x at PDU offset %d' % (err.tag, err.offset))

# Compatibility mode: skip structurally complete vendor/unknown TLVs.
pdu = smpp.parse_pdu(raw_pdu, allow_unknown_opt_params=True)
```
