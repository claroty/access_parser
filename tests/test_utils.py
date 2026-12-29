import struct
import unittest

from access_parser.utils import mdb_date_to_readable


def bits(value):
    return struct.unpack("Q", struct.pack("<d", value))[0]


class DateTests(unittest.TestCase):
    def test_nan_is_empty_date(self):
        # Issue #46: an empty date stored as NaN raised ValueError
        self.assertEqual(mdb_date_to_readable(bits(float("nan"))), "(Empty Date)")

    def test_zero_is_empty_date(self):
        self.assertEqual(mdb_date_to_readable(bits(0.0)), "(Empty Date)")

    def test_regular_date(self):
        self.assertEqual(mdb_date_to_readable(bits(45000.5)), "2023-03-15 12:00:00")

    def test_date_before_epoch(self):
        self.assertEqual(mdb_date_to_readable(bits(-1.25)), "1899-12-28 18:00:00")


if __name__ == "__main__":
    unittest.main()
