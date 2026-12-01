# SPDX-License-Identifier: GPL-2.0-or-later
"""Compose the 64 MiB NOR image for the emulator's Z5_NOR_IMAGE model (2026-12-01).

Input: a full read-out of the camera's NOR (research/ptp/nor_backup.py, 0x10000000..0x13FFFFFF) and the MAIN
payload the emulator runs (-bios). Output: the read-out with MAIN blocks 1..0x109 erased and the payload written
at 0x10020000, so the boot block, settings records, exception log and sensor adjustment data are the camera's
own. The backup itself is never modified; the composed copy goes into the run directory and receives the
firmware's NOR writes (Z5_NOR_WRITEBACK=1), which `changed_blocks` reports afterwards. camera_verified: false
for anything the emulator does with it; the layout facts are from research/sapp-recovery/Ca.md (Ca48/Ca49).
"""
import hashlib

NOR_BASE = 0x10000000
NOR_SIZE = 0x04000000
BLOCK = 0x20000
MAIN_FIRST_BLOCK = 1
MAIN_LAST_BLOCK = 0x109          # 0x12120000..0x1213FFFF, last block of the MAIN area (Ca49)
BOOT_FIRST_WORD = bytes.fromhex('18f09fe5')
CALIBRATION = (0x13E80000, 0x180000)


def compose(backup: bytes, main: bytes) -> bytes:
    if len(backup) != NOR_SIZE:
        raise ValueError(f'NOR backup must be 64 MiB, got {len(backup)} bytes')
    if backup[:4] != BOOT_FIRST_WORD:
        raise ValueError('NOR backup does not start with the Z5 boot block (byte order or wrong file)')
    start, end = MAIN_FIRST_BLOCK * BLOCK, (MAIN_LAST_BLOCK + 1) * BLOCK
    if not main or start + len(main) > end:
        raise ValueError('MAIN payload does not fit blocks 1..0x109')
    image = bytearray(backup)
    image[start:end] = b'\xff' * (end - start)
    image[start:start + len(main)] = main
    return bytes(image)


def summary(image: bytes) -> dict:
    cal_off = CALIBRATION[0] - NOR_BASE
    footer = image[cal_off + CALIBRATION[1] - 4:cal_off + CALIBRATION[1]]
    return dict(sha256=hashlib.sha256(image).hexdigest(),
                boot_block_sha256=hashlib.sha256(image[:BLOCK]).hexdigest(),
                adjustment_data_footer=footer.decode('latin-1'),
                adjustment_data_version=image[cal_off + 0xB8012])


def changed_blocks(before: bytes, after: bytes) -> list:
    if len(before) != len(after):
        raise ValueError('size changed')
    return [f'0x{NOR_BASE + b * BLOCK:08X}' for b in range(len(before) // BLOCK)
            if before[b * BLOCK:(b + 1) * BLOCK] != after[b * BLOCK:(b + 1) * BLOCK]]
