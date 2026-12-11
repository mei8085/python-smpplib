#
# Exceptions
#


class UnknownCommandError(Exception):
    """Raised when unknown command ID is received"""


class ConnectionError(Exception):
    """Connection error"""


class PDUError(RuntimeError):
    """Error processing PDU"""


class MessageTooLong(ValueError):
    """Text too long to fit 255 SMS"""


class ReassemblyError(Exception):
    """Base class for inbound concatenated message reassembly failures"""


class MalformedUDHError(ReassemblyError):
    """Raised when a PDU flagged with UDHI carries an unparseable User Data Header"""


class ReassemblyConflictError(ReassemblyError):
    """Raised when two fragments of the same message claim the same part
    with inconsistent content, or disagree on the number of parts"""


class ReassemblyTimeoutError(ReassemblyError):
    """Raised when not all fragments of a message arrived before the deadline"""


class ReassemblyQuotaExceeded(ReassemblyError):
    """Raised when storing a fragment would exceed the configured maximum
    number of active partial messages or their total resident byte count"""
