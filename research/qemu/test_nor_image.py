import unittest

import nor_image as n


def fake_backup():
    image = bytearray(b'\xff' * n.NOR_SIZE)
    image[:4] = n.BOOT_FIRST_WORD
    image[n.BLOCK:n.BLOCK + 8] = b'OLDMAIN!'
    image[n.MAIN_LAST_BLOCK * n.BLOCK + 0x100:n.MAIN_LAST_BLOCK * n.BLOCK + 0x104] = b'TAIL'
    cal = n.CALIBRATION[0] - n.NOR_BASE
    image[cal + n.CALIBRATION[1] - 4:cal + n.CALIBRATION[1]] = b'ENDM'
    image[cal + 0xB8012] = 0x19
    image[0x2E20000] = 0x12        # a settings record outside MAIN
    return bytes(image)


class NorImageTest(unittest.TestCase):
    def test_compose_replaces_only_main_blocks(self):
        backup = fake_backup()
        image = n.compose(backup, b'NEWMAIN')
        self.assertEqual(image[:n.BLOCK], backup[:n.BLOCK])
        self.assertEqual(image[n.BLOCK:n.BLOCK + 8], b'NEWMAIN\xff')
        self.assertNotIn(b'TAIL', image[n.BLOCK:(n.MAIN_LAST_BLOCK + 1) * n.BLOCK])
        self.assertEqual(image[(n.MAIN_LAST_BLOCK + 1) * n.BLOCK:], backup[(n.MAIN_LAST_BLOCK + 1) * n.BLOCK:])
        s = n.summary(image)
        self.assertEqual((s['adjustment_data_footer'], s['adjustment_data_version']), ('ENDM', 0x19))

    def test_rejects_bad_inputs(self):
        backup = fake_backup()
        with self.assertRaises(ValueError):
            n.compose(backup[:-2], b'X')
        swapped = bytearray(backup)
        swapped[:4] = bytes.fromhex('f018e59f')
        with self.assertRaises(ValueError):
            n.compose(bytes(swapped), b'X')
        with self.assertRaises(ValueError):
            n.compose(backup, b'\0' * (n.MAIN_LAST_BLOCK * n.BLOCK + 1))

    def test_changed_blocks(self):
        a = fake_backup()
        b = bytearray(a)
        b[0x2E20010] = 0
        self.assertEqual(n.changed_blocks(a, bytes(b)), ['0x12E20000'])


if __name__ == '__main__':
    unittest.main()
