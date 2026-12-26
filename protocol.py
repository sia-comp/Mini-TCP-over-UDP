import struct
from dataclasses import dataclass

MSS = 1000
HEADER_SIZE = 17
SYN = 0x01
ACK = 0x02
FIN = 0x04
DATA = 0x08
HEADER_FORMAT = "!IIBIHH"


@dataclass
class Packet:
    seq_num: int = 0
    ack_num: int = 0
    flags: int = 0
    window: int = 0
    payload: bytes = b""
    checksum: int = 0


def internet_checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"

    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) | data[i + 1]
        total += word
        total = (total & 0xFFFF) + (total >> 16)

    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    return (~total) & 0xFFFF


def encode_packet(packet: Packet) -> bytes:
    if not isinstance(packet.payload, bytes):
        raise TypeError("Payload must be bytes")
    if len(packet.payload) > 0xFFFF:
        raise ValueError("Payload is too large")
    if not 0 <= packet.seq_num <= 0xFFFFFFFF:
        raise ValueError("Invalid sequence number")
    if not 0 <= packet.ack_num <= 0xFFFFFFFF:
        raise ValueError("Invalid acknowledgment number")
    if not 0 <= packet.window <= 0xFFFFFFFF:
        raise ValueError("Invalid window size")
    if not 0 <= packet.flags <= 0xFF:
        raise ValueError("Invalid flags")

    payload_len = len(packet.payload)
    header = struct.pack(
        HEADER_FORMAT,
        packet.seq_num,
        packet.ack_num,
        packet.flags,
        packet.window,
        payload_len,
        0,
    )

    checksum = internet_checksum(header + packet.payload)
    checksum = ((checksum & 0xFF) << 8) | (checksum >> 8)

    header = struct.pack(
        HEADER_FORMAT,
        packet.seq_num,
        packet.ack_num,
        packet.flags,
        packet.window,
        payload_len,
        checksum,
    )
    return header + packet.payload


def decode_packet(data: bytes) -> Packet:
    if len(data) < HEADER_SIZE:
        raise ValueError("Packet is shorter than header")

    seq_num, ack_num, flags, window, payload_len, received_checksum = struct.unpack(
        HEADER_FORMAT, data[:HEADER_SIZE]
    )
    payload = data[HEADER_SIZE:]

    if len(payload) != payload_len:
        raise ValueError("Payload length mismatch")
    if internet_checksum(data) != 0:
        raise ValueError("Checksum error")

    return Packet(
        seq_num=seq_num,
        ack_num=ack_num,
        flags=flags,
        window=window,
        payload=payload,
        checksum=received_checksum,
    )


def verify_checksum(data: bytes) -> bool:
    try:
        if len(data) < HEADER_SIZE:
            return False
        return internet_checksum(data) == 0
    except (TypeError, ValueError):
        return False


def has_flag(packet: Packet, flag: int) -> bool:
    return (packet.flags & flag) != 0