#!/usr/bin/env python3
"""Exercise NFC on an idle Rev B over USB. Keep readers away during the 1 sat requests."""
import argparse
import re
import time

import serial

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("port")
args = parser.parse_args()
prompt = b"nucula> "


def command(line, expected):
    board.write(line.encode() + b"\r")
    reply = board.read_until(prompt)
    if not reply.endswith(prompt) or expected.encode() not in reply:
        raise AssertionError(f"{line!r} did not return {expected!r}")
    return reply


with serial.Serial(args.port, 115200, timeout=1, write_timeout=1, exclusive=True) as board:
    # Opening native USB can reset the C3. Test the first available prompt.
    board.write(b"\x03")
    for _ in range(30):
        if board.read_until(prompt).endswith(prompt):
            break
    else:
        raise TimeoutError("No console prompt")
    board.timeout = 7
    command("nfc", "nfc: idle")
    for delay in (0, 10, 0):
        time.sleep(delay)
        tasks = command("tasks", "stack-min")
        assert len(re.findall(rb"(?m)^nfc\s+\d+\s+\d+", tasks)) == 1
        command("nfc request 1 u=sat", "requesting 1 sat via NFC")
        try:
            time.sleep(0.3)
            command("nfc", "nfc: waiting")
            command("nfc request 2 u=sat", "error: NFC already running")
            command("nfc", "nfc: waiting")
        finally:
            command("nfc stop", "nfc stopped")
        command("nfc", "nfc: idle")
    print("NFC startup, duplicate rejection, cancellation and repeated requests passed")
