#
# Exceptions
#


class UnknownCommandError(Exception):
    """Raised when unknown command ID is received"""


class ConnectionError(Exception):
    """Connection error"""


class IncompletePDUError(ConnectionError):
    """The connection was closed before a complete PDU was received.

    The receive buffer still holds the partial frame (and the framing
    progress is not lost), but the socket can no longer be used to finish
    the PDU.  This is a :class:`ConnectionError` so existing handlers that
    catch ``exceptions.ConnectionError`` keep working.
    """


# Descriptive alias for the same truncation condition.
TruncatedPDUError = IncompletePDUError


class PDUError(RuntimeError):
    """Error processing PDU"""


class MessageTooLong(ValueError):
    """Text too long to fit 255 SMS"""
