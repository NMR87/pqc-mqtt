"""MQTT 5 packet forms used by the serial B02 publisher (OASIS §§2.2, 3.1–3.4)."""
from dataclasses import dataclass


class ProtocolError(ValueError):
    pass


def varint(value):
    if not 0 <= value <= 268435455:
        raise ValueError("MQTT variable integer outside range")
    out = bytearray()
    while value >= 128:
        out.append(128 | value % 128)
        value //= 128
    out.append(value)
    return bytes(out)


def blob(data):
    return len(data).to_bytes(2, "big") + data


def packet(header, body):
    return bytes([header]) + varint(len(body)) + body


def requests(client_id, topic, username, password, payload):
    if len(payload) != 1024 or not topic or any(c in topic for c in ("+", "#", "\0")):
        raise ValueError("require a concrete topic and 1024 payload bytes")
    # v5, username/password + Clean Start, 60 s keepalive. No properties:
    # Session Expiry defaults to zero. One outstanding QoS 1 message.
    connect = b"\x00\x04MQTT\x05\xc2\x00\x3c\x00"
    connect += blob(client_id.encode()) + blob(username.encode()) + blob(password)
    topic_field = blob(topic.encode())
    return [packet(0x10, connect)] + [
        packet(0x32, topic_field + i.to_bytes(2, "big") + b"\0" + payload)
        for i in range(1, 12)
    ]


def read_varint(take):
    value = 0
    for offset in range(4):
        digit = take(1)[0]
        value += (digit & 127) << (7 * offset)
        if digit < 128:
            if offset and digit == 0:
                raise ProtocolError("noncanonical_variable_integer")
            return value
    raise ProtocolError("invalid_variable_integer")


class Fields:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, size):
        end = self.pos + size
        if end > len(self.data):
            raise ProtocolError("truncated_field")
        part = self.data[self.pos:end]
        self.pos = end
        return part

    def number(self, size):
        return int.from_bytes(self.take(size), "big")

    def string(self):
        value = self.take(self.number(2)).decode("utf-8")
        if "\0" in value:
            raise ProtocolError("invalid_utf8_string")
        return value


# The measured client requests username/password auth and supplies a client ID.
# No enhanced auth, assigned client identifier or response information requested.
WIDTH = {0x11: 4, 0x13: 2, 0x21: 2, 0x22: 2, 0x24: 1, 0x25: 1,
         0x27: 4, 0x28: 1, 0x29: 1, 0x2A: 1}
BOOL = {0x24, 0x25, 0x28, 0x29, 0x2A}


def properties(fields, connack):
    size = read_varint(fields.take)
    if fields.pos + size != len(fields.data):
        raise ProtocolError("incorrect_property_length")
    values = {}
    while fields.pos < len(fields.data):
        prop = read_varint(fields.take)
        if prop == 0x26:
            fields.string()
            fields.string()
            continue
        if prop in values:
            raise ProtocolError("duplicate_property")
        if prop == 0x1F or (connack and prop == 0x1C):
            values[prop] = fields.string()
        elif connack and prop in WIDTH:
            value = fields.number(WIDTH[prop])
            if (prop in BOOL and value > 1) or (prop in (0x21, 0x27) and value == 0):
                raise ProtocolError("bad_property_value")
            values[prop] = value
        else:
            raise ProtocolError(f"unexpected_property_{prop:02x}")
    return values


@dataclass(frozen=True)
class Ack:
    header: int
    reason: int
    packet_id: int | None = None
    session_flags: int | None = None
    max_packet: int | None = None
    max_qos: int = 2


def read_ack(take):
    header = take(1)[0]
    size = read_varint(take)
    if size > 65536:
        raise ProtocolError("ack_exceeds_instrument_limit")
    f = Fields(take(size))
    if header == 0x20:
        flags, reason = f.take(2)
        props = properties(f, True)
        return Ack(header, reason, session_flags=flags, max_packet=props.get(0x27),
                   max_qos=props.get(0x24, 2))
    if header == 0x40:
        packet_id = f.number(2)
        reason = f.number(1) if size >= 3 else 0
        if size >= 4:
            properties(f, False)
        return Ack(header, reason, packet_id=packet_id)
    if header == 0xE0:
        raise ProtocolError(f"broker_disconnect_0x{f.number(1) if size else 0:02x}")
    raise ProtocolError(f"unexpected_header_0x{header:02x}")
