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


class OptionalParameterError(PDUError, UnknownCommandError):
    """Error while parsing an SMPP optional (TLV) parameter.

    Raised by the boundary-strict optional parameter parser when a TLV is
    truncated, runs past the end of the PDU, uses an unknown tag in strict
    mode, or when a known parameter's value length does not match the length
    declared by its :class:`smpplib.command.Param`.

    Attributes:
        tag: TLV tag code of the first offending parameter (``int``).  It is
            ``None`` when even the 2-byte tag header could not be read.
        offset: zero-based byte offset of the offending tag's first byte
            within the complete PDU.  When the parser is fed a standalone
            optional-parameter section this is relative to that buffer.
        position: alias of :attr:`offset`.
        length: TLV declared value length, once the 4-byte TLV header was
            readable (otherwise ``None``).
        expected_length: length declared by the parameter's fixed-size
            ``Param`` (an ``int``, or ``0`` for a presence-only flag), or
            ``None`` when the parameter is variable length or the header
            could not be read.
    """

    def __init__(self, message=None, tag=None, offset=None, length=None,
                 expected_length=None):
        if message is None:
            parts = ['Malformed optional parameter']
            if tag is not None:
                parts.append('tag 0x%04x' % tag)
            if offset is not None:
                parts.append('at PDU offset %d (0x%x)' % (offset, offset))
            if length is not None:
                parts.append('declared length %d' % length)
            if expected_length is not None:
                parts.append('expected length %s' % expected_length)
            message = ', '.join(parts)

        super(OptionalParameterError, self).__init__(message)

        self.tag = tag
        self.tag_code = tag
        self.offset = offset
        self.position = offset
        self.pdu_offset = offset
        self.length = length
        self.expected_length = expected_length


# Convenience aliases for the same error, so callers/tests can import the
# name that best matches the failure they are handling.
OptionalParamError = OptionalParameterError
OptionalParameterParseError = OptionalParameterError
InvalidOptionalParameterError = OptionalParameterError
MalformedOptionalParameterError = OptionalParameterError
OptionalTLVError = OptionalParameterError
TLVParseError = OptionalParameterError
OptionalParameterValueError = OptionalParameterError
PDUOptionalParameterError = OptionalParameterError
