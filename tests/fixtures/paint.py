"""Recognize the fixture's post-keypress pixels in the actual native display."""

import asyncio
import base64
import os
import subprocess


class PaintProof:
    EXPECTED = (187, 216, 88)

    def __init__(self):
        self.matches = False
        self.streams = {}
        self.expected = self.EXPECTED

    def expect(self, color):
        self.expected = color
        self.matches = False

    def color(self, color):
        return all(abs(actual - expected) <= 8 for actual, expected in zip(color, self.expected))

    def image(self, data):
        if not isinstance(data, bytes) or not 0 < len(data) <= 4 * 1024 * 1024:
            raise AssertionError("Unexpected test-peer image size")
        helper = os.environ.get("PAMOLIVE_PAINT_PROOF_HELPER", "/opt/pamolive-test/paint-probe")
        try:
            result = subprocess.run(
                [helper, *map(str, self.expected)],
                input=data,
                capture_output=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise AssertionError("Test-peer image decoder unavailable") from exc
        if result.returncode not in (0, 1) or result.stdout or result.stderr:
            raise AssertionError("Unexpected test-peer image shape")
        self.matches = self.matches or result.returncode == 0

    def observe(self, instruction):
        opcode, args = instruction.opcode, instruction.arguments
        if opcode == "cfill" and len(args) == 6:
            self.matches = self.matches or self.color(tuple(map(int, args[2:5])))
        elif opcode == "img" and len(args) == 6:
            self.streams[args[0]] = bytearray()
        elif opcode == "blob" and args[0] in self.streams:
            target = self.streams[args[0]]
            target.extend(base64.b64decode(args[1], validate=True))
            if len(target) > 4 * 1024 * 1024:
                raise AssertionError("Unexpected test-peer image size")
        elif opcode == "end" and args[0] in self.streams:
            self.image(bytes(self.streams.pop(args[0])))
        elif opcode in ("png", "jpeg"):
            self.image(base64.b64decode(args[-1], validate=True))

    async def wait(self, task):
        async with asyncio.timeout(8):
            while not self.matches:
                if task.done():
                    task.result()
                    raise AssertionError("Display stopped before the target's pixels arrived")
                await asyncio.sleep(0.02)
