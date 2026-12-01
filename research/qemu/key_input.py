# SPDX-License-Identifier: GPL-2.0-or-later
"""C1.50 native input: AO keys plus the DISP switch absent from its AO table."""
import struct

AO_KEYS = {'right': 34, 'left': 35, 'up': 36, 'down': 37,
           'menu': 67, 'play': 68, 'delete': 69, 'i': 72, 'ok': 74,
           'help': 70, 'zoom_in': 75, 'zoom_out': 76}
KEYS = dict(AO_KEYS, disp=None, half_press=None, eye_on=None, eye_off=None, eye_auto=None, dial0=None, dial1=None, dial2=None, dial3=None, dial4=None, dial5=None)
# Eye sensor: 10246ca2 is the setter of the stock 'EyeSensor %d' command (1059ac56). It stores the forced state in
# 0xC1808458 + 1 (1 = eye at the finder, 2 = no eye, 0 = read the sensor again) and calls the registered
# listener with 10246bbe's result, so the firmware itself switches LCD <-> EVF (B24 camera: mode 3, 1280x960).
EYE_SET = 0x10246ca2
EYE_KEYS = {'eye_on': 1, 'eye_off': 2, 'eye_auto': 0}
# ID_SW2_DISP at 10737C70; ID_SW1_INFO/AO71 is a different physical input.
RAW_KEYS = {'disp': (2, 0x100000), 'half_press': (0, 0x80000000)}
SWITCH_SNAPSHOT, SWITCH_SUBMIT, AO_PRESS = 0x101ED79E, 0x101ED678, 0x1059AE16


def key_metadata(name):
    if name.startswith('dial'):
        return dict(ao_index=None, dial=int(name[4:]))
    if name in EYE_KEYS:
        return dict(ao_index=None, eye_sensor=EYE_KEYS[name])
    if name in RAW_KEYS:
        group, mask = RAW_KEYS[name]
        return dict(ao_index=None, switch_group=group, switch_mask=hex(mask))
    return dict(ao_index=AO_KEYS[name])


def switch_payloads(data, group, mask):
    """Mirror 1059AE16's 52-byte snapshot packing without losing other inputs."""
    if len(data) < 0x9c or group not in range(4) or not 0 < mask <= 0xffffffff:
        raise ValueError('invalid native switch snapshot or mask')
    values = [struct.unpack_from('<I', data, offset)[0] for offset in (4, 0x18, 0x2c, 0x40)]
    if values[group] & mask:
        raise ValueError('requested switch is already pressed')
    encoders = [struct.unpack_from('<H', data, offset)[0] for offset in (0x64, 0x6c, 0x74, 0x7c, 0x84, 0x8c)]
    tail = [struct.unpack_from('<I', data, offset)[0] for offset in (0x94, 0x98)]
    released = struct.pack('<8I6H2I', *values, 0, 0, 0, 0, *encoders, *tail)
    values[group] |= mask
    pressed = struct.pack('<8I6H2I', *values, 0, 0, 0, 0, *encoders, *tail)
    return pressed, released


def press_key(name, call, memory, settle, prefix='native_key'):
    """Call only firmware input APIs. settle runs and returns to a safe rendezvous."""
    if name in EYE_KEYS:
        call(f'{prefix}_{name}', EYE_SET, bytes(4), [EYE_KEYS[name]])
        return
    if name.startswith('dial'):   # one step of one rotary input in the switch snapshot
        result = call(f'{prefix}_snapshot', SWITCH_SNAPSHOT, bytes(4), [])
        pointer = int(result['return_r0'], 16)
        data = memory(pointer, 0x9c)
        values = [struct.unpack_from('<I', data, o)[0] for o in (4, 0x18, 0x2c, 0x40)]
        enc = [struct.unpack_from('<H', data, o)[0] for o in (0x64, 0x6c, 0x74, 0x7c, 0x84, 0x8c)]
        tail = [struct.unpack_from('<I', data, o)[0] for o in (0x94, 0x98)]
        print('VUI dial snapshot', [hex(v) for v in values], enc, flush=True)
        enc[int(name[4:])] = (enc[int(name[4:])] + 1) & 0xffff
        call(f'{prefix}_{name}', SWITCH_SUBMIT, struct.pack('<8I6H2I', *values, 0, 0, 0, 0, *enc, *tail), [('scratch', 0)])
        return
    if name not in RAW_KEYS:
        words = [0] * 8
        index = AO_KEYS[name]
        words[index // 32] = 1 << (index % 32)
        words[4] = 10
        call(f'{prefix}_{name}', AO_PRESS, struct.pack('<8I', *words),
             [('scratch', 0), 5, ('scratch', 20)])
        return
    result = call(f'{prefix}_snapshot', SWITCH_SNAPSHOT, bytes(4), [])
    pointer = int(result['return_r0'], 16)
    if not 0xc1800000 <= pointer <= 0xcd800000 - 0x9c:
        raise ValueError('native switch snapshot pointer outside RAM')
    pressed, released = switch_payloads(memory(pointer, 0x9c), *RAW_KEYS[name])
    # A failed fixture may retain guest/scratch state for diagnosis. Do not
    # overwrite it with another fixture; boot_probe aborts and stops QEMU.
    call(f'{prefix}_{name}_press', SWITCH_SUBMIT, pressed, [('scratch', 0)])
    try:
        settle()
    finally:
        call(f'{prefix}_{name}_release', SWITCH_SUBMIT, released, [('scratch', 0)])
