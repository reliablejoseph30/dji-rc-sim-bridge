"""Probe each DJI serial port: listen quietly, then ask "what version are you?".

Safe to run: the only thing we send is a read-only version query
(command set 0x00 "general", command 0x01 "get version").

Usage:  python scripts/probe_ports.py
"""
import glob
import time

import serial  # from the pyserial package

from dji_rc_bridge import duml

PC = 0x2A                 # sender: device type 10 (PC), index 1
REMOTE_CONTROLLER = 0x06  # receiver: device type 6 (remote controller), index 0


def read_for(port: serial.Serial, seconds: float) -> bytes:
    """Collect whatever bytes arrive on the port for a number of seconds."""
    data = bytearray()
    end = time.time() + seconds
    while time.time() < end:
        data += port.read(port.in_waiting or 1)
    return bytes(data)


def describe(raw: bytes) -> None:
    print(f"    {len(raw)} bytes received")
    if not raw:
        return
    print(f"    first bytes: {raw[:48].hex(' ')}")
    for pkt in duml.split_stream(bytearray(raw)):
        try:
            f = duml.parse(pkt)
        except ValueError as err:
            print(f"    bad packet ({err}): {pkt.hex(' ')}")
            continue
        kind = "REPLY" if f["is_reply"] else "msg"
        print(f"    {kind}: {f['sender']} -> {f['receiver']}  "
              f"set=0x{f['cmd_set']:02x} id=0x{f['cmd_id']:02x}  "
              f"payload={f['payload'].hex(' ')}")


def probe(path: str) -> None:
    print(f"\n=== {path}")
    # CDC-ACM ports ignore the baud rate, but pyserial needs a value.
    with serial.Serial(path, baudrate=115200, timeout=0.1) as port:
        print("  1) listening for 2 s without sending anything...")
        describe(read_for(port, 2))

        request = duml.build(PC, REMOTE_CONTROLLER, seq=1, attr=0x40,
                             cmd_set=0x00, cmd_id=0x01)
        print(f"  2) sending version request: {request.hex(' ')}")
        port.write(request)
        describe(read_for(port, 2))


def main() -> None:
    ports = sorted(glob.glob("/dev/serial/by-id/*DJI*"))
    if not ports:
        print("No DJI serial ports found. Is the RC-N2 on and plugged into the bottom USB-C port?")
        return
    for path in ports:
        try:
            probe(path)
        except serial.SerialException as err:
            print(f"  could not open: {err}")


if __name__ == "__main__":
    main()