
import unittest

from analysis.risk_analyzer import calculate_risk


class RiskAnalyzerTests(unittest.TestCase):

    def test_ftp_risk(self):

        results = [
            {
                "port": 21,
                "protocol": "TCP",
                "state": "OPEN",
                "service": "FTP"
            }
        ]

        result = calculate_risk(results)

        self.assertEqual(result["score"], 25)
        self.assertEqual(result["severity"], "MEDIUM")

    def test_closed_port_ignored(self):

        results = [
            {
                "port": 21,
                "protocol": "TCP",
                "state": "CLOSED",
                "service": "FTP"
            }
        ]

        result = calculate_risk(results)

        self.assertEqual(result["score"], 0)

    def test_multiple_services(self):

        results = [
            {
                "port": 21,
                "protocol": "TCP",
                "state": "OPEN",
                "service": "FTP"
            },
            {
                "port": 23,
                "protocol": "TCP",
                "state": "OPEN",
                "service": "TELNET"
            }
        ]

        result = calculate_risk(results)

        self.assertEqual(result["score"], 60)
        self.assertEqual(result["severity"], "HIGH")


if __name__ == "__main__":
    unittest.main()
