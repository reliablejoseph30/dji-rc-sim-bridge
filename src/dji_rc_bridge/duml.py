"""DUML: the packet format DJI devices use to talk over USB/serial.

Packet layout (all multi-byte fields are little-endian):

  byte 0      0x55               magic "start of packet" byte
  byte 1-2    length + version   low 10 bits = total length, high 6 bits = version (1)
  byte 3      CRC8               checksum of bytes 0-2 (the header)
  byte 4      sender             device type (low 5 bits) + index (high 3 bits)
  byte 5      receiver           same encoding as sender
  byte 6-7    sequence number    lets us match a reply to our request
  byte 8      attributes         0x40 = request, please reply; bit 7 set = this is a reply
  byte 9      command set        group of commands (0x00 = general, 0x06 = remote controller)
  byte 10     command id         which command inside that set
  byte 11..   payload            command-specific data (may be empty)
  last 2      CRC16              checksum of everything before it
"""

MAGIC = 0x55
HEADER_LEN = 11  # bytes 0..10
MIN_LEN = HEADER_LEN + 2  # header + CRC16, no payload

# A few device-type numbers used in the sender/receiver bytes.
DEVICE_TYPES = {
    1: "camera", 2: "app", 3: "flight controller", 4: "gimbal",
    6: "remote controller", 9: "video link", 10: "PC", 11: "battery",
}


def crc8(data: bytes, init: int = 0x77) -> int:
    """DJI header checksum (CRC-8/Maxim polynomial, DJI's start value 0x77)."""
    crc = init
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8C if crc & 1 else crc >> 1
    return crc


def crc16(data: bytes, init: int = 0x3692) -> int:
    """DJI whole-packet checksum (CRC-16/CCITT reflected, DJI's start value 0x3692)."""
    crc = init
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc


def device_name(addr: int) -> str:
    dev_type, index = addr & 0x1F, addr >> 5
    return f"{DEVICE_TYPES.get(dev_type, f'type {dev_type}')}#{index}"


def build(sender: int, receiver: int, seq: int, attr: int,
          cmd_set: int, cmd_id: int, payload: bytes = b"") -> bytes:
    """Build a complete DUML packet with both checksums filled in."""
    length = MIN_LEN + len(payload)
    len_ver = length | (1 << 10)  # version 1 sits above the 10 length bits
    head = bytes([MAGIC, len_ver & 0xFF, len_ver >> 8])
    body = head + bytes([crc8(head), sender, receiver, seq & 0xFF, seq >> 8,
                         attr, cmd_set, cmd_id]) + payload
    c = crc16(body)
    return body + bytes([c & 0xFF, c >> 8])


def parse(packet: bytes) -> dict:
    """Check both checksums and split a packet into named fields."""
    if len(packet) < MIN_LEN or packet[0] != MAGIC:
        raise ValueError("not a DUML packet")
    length = (packet[1] | (packet[2] << 8)) & 0x3FF
    if length != len(packet):
        raise ValueError(f"length field says {length}, got {len(packet)} bytes")
    if crc8(packet[:3]) != packet[3]:
        raise ValueError("header CRC8 mismatch")
    if crc16(packet[:-2]) != (packet[-2] | (packet[-1] << 8)):
        raise ValueError("packet CRC16 mismatch")
    return {
        "sender": device_name(packet[4]),
        "receiver": device_name(packet[5]),
        "seq": packet[6] | (packet[7] << 8),
        "is_reply": bool(packet[8] & 0x80),
        "cmd_set": packet[9],
        "cmd_id": packet[10],
        "payload": packet[HEADER_LEN:-2],
    }


def split_stream(buf: bytearray):
    """Pull complete packets out of a byte stream; leaves any partial packet in buf."""
    packets = []
    while True:
        start = buf.find(MAGIC)
        if start < 0:
            buf.clear()
            break
        del buf[:start]  # throw away junk before the magic byte
        if len(buf) < 4:
            break
        if crc8(bytes(buf[:3])) != buf[3]:
            del buf[0]  # false start: 0x55 was just a data byte
            continue
        length = (buf[1] | (buf[2] << 8)) & 0x3FF
        if len(buf) < length:
            break  # wait for the rest of this packet
        packets.append(bytes(buf[:length]))
        del buf[:length]
    return packets