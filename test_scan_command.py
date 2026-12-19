
import argparse
import unittest
from unittest.mock import Mock

from cli.scan_command import (
    positive_float,
    positive_int,
    validate_scan_inputs,
)


class TestScanCommand(unittest.TestCase):

    def test_valid_timeout(self):
        self.assertEqual(positive_float("2"), 2.0)

    def test_invalid_timeout(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            positive_float("-1")

    def test_valid_workers(self):
        self.assertEqual(positive_int("10"), 10)

    def test_invalid_workers(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            positive_int("0")

    def test_valid_ports(self):
        args = argparse.Namespace(
            target="127.0.0.1",
            ports="80,443"
        )

        def fake_parse_ports(value):
            return [80, 443]

        ports = validate_scan_inputs(args, fake_parse_ports)

        self.assertEqual(ports, [80, 443])

    def test_invalid_port_number(self):
        args = argparse.Namespace(
            target="127.0.0.1",
            ports="99999"
        )

        def fake_parse_ports(value):
            return [99999]

        with self.assertRaises(ValueError):
            validate_scan_inputs(args, fake_parse_ports)

    def test_empty_target(self):
        args = argparse.Namespace(
            target="",
            ports="80"
        )

        with self.assertRaises(ValueError):
            validate_scan_inputs(args, lambda value: [80])


if __name__ == "__main__":
    unittest.main()
