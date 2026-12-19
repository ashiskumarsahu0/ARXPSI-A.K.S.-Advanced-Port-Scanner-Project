
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

from config import config_manager


class TestConfigManager(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.config_file = Path(self.temp_dir.name) / "config.json"

        self.patcher = patch.object(
            config_manager,
            "CONFIG_FILE",
            self.config_file
        )

        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        self.temp_dir.cleanup()

    def test_load_default_config(self):
        config = config_manager.load_config()

        self.assertEqual(
            config["scan"]["default_protocol"], "tcp"
        )

        self.assertTrue(self.config_file.exists())

    def test_validate_default_config(self):
        config = config_manager.load_config()

        self.assertTrue(
            config_manager.validate_config(config)
        )

    def test_invalid_protocol(self):
        config = config_manager.load_config()
        config["scan"]["default_protocol"] = "invalid"

        with self.assertRaises(ValueError):
            config_manager.validate_config(config)

    def test_invalid_timeout(self):
        config = config_manager.load_config()
        config["scan"]["timeout"] = -1

        with self.assertRaises(ValueError):
            config_manager.validate_config(config)

    def test_update_config(self):
        config_manager.load_config()

        config_manager.update_config(
            "scan", "timeout", 3
        )

        config = config_manager.load_config()

        self.assertEqual(config["scan"]["timeout"], 3)

    def test_reset_config(self):
        config_manager.load_config()

        config_manager.update_config(
            "scan", "timeout", 5
        )

        config_manager.reset_config()

        config = config_manager.load_config()

        self.assertEqual(config["scan"]["timeout"], 2)


if __name__ == "__main__":
    unittest.main()
