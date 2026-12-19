import unittest

from utils.validator import validate_domain, validate_ip


class ValidatorTests(unittest.TestCase):
    def test_valid_ipv4(self):
        self.assertTrue(validate_ip("127.0.0.1")["valid"])

    def test_invalid_ip(self):
        self.assertFalse(validate_ip("999.999.999.999")["valid"])

    def test_valid_domain(self):
        self.assertTrue(validate_domain("example.com"))

    def test_invalid_domain(self):
        self.assertFalse(validate_domain("invalid_domain"))


if __name__ == "__main__":
    unittest.main()
