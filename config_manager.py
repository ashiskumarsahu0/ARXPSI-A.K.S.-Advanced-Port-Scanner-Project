import json
from pathlib import Path
from copy import deepcopy

# Configuration file location
CONFIG_FILE = Path(__file__).resolve().parent / "config.json"

# Default configuration
DEFAULT_CONFIG = {
    "application": {
        "name": "ARXPSI",
        "full_name": "A.K.S. Advanced Port Scanner",
        "version": "1.0.0"
    },
    "scan": {
        "default_protocol": "tcp",
        "default_ports": "1-1000",
        "timeout": 2,
        "max_workers": 100
    },
    "discovery": {
        "timeout": 1,
        "max_workers": 50
    },
    "reports": {
        "output_directory": "reports",
        "formats": ["pdf", "csv", "json"]
    },
    "security": {
        "require_authorization_confirmation": True
    }
}

def validate_config(config):
    """Validate ARXPSI configuration settings."""

    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object.")

    try:
        protocol = config["scan"]["default_protocol"]
        ports = config["scan"]["default_ports"]
        timeout = config["scan"]["timeout"]
        workers = config["scan"]["max_workers"]

        discovery_timeout = config["discovery"]["timeout"]
        discovery_workers = config["discovery"]["max_workers"]

        output_dir = config["reports"]["output_directory"]
        formats = config["reports"]["formats"]

        authorization = config["security"][
            "require_authorization_confirmation"
        ]

    except (KeyError, TypeError):
        raise ValueError("Missing or invalid configuration fields.")

    if protocol not in ("tcp", "udp", "both"):
        raise ValueError("Protocol must be tcp, udp or both.")

    if not isinstance(ports, str) or not ports.strip():
        raise ValueError("Default ports must be a non-empty string.")

    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 60:
        raise ValueError("Scan timeout must be between 0 and 60 seconds.")

    if isinstance(workers, bool) or not isinstance(workers, int) or not 1 <= workers <= 500:
        raise ValueError("Max workers must be between 1 and 500.")

    if isinstance(discovery_timeout, bool) or not isinstance(discovery_timeout, (int, float)) or not 0 < discovery_timeout <= 60:
        raise ValueError("Discovery timeout must be between 0 and 60 seconds.")

    if isinstance(discovery_workers, bool) or not isinstance(discovery_workers, int) or not 1 <= discovery_workers <= 500:
        raise ValueError("Discovery workers must be between 1 and 500.")

    if not isinstance(output_dir, str) or not output_dir.strip():
        raise ValueError("Report output directory must be a non-empty string.")

    if not isinstance(formats, list) or not formats:
        raise ValueError("Report formats must be a non-empty list.")

    if any(fmt not in ("pdf", "csv", "json") for fmt in formats):
        raise ValueError("Supported formats: pdf, csv, json.")

    if not isinstance(authorization, bool):
        raise ValueError("Authorization confirmation must be true or false.")

    return True

def save_config(config):
    """Validate and save configuration to JSON."""

    validate_config(config)

    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)

    with CONFIG_FILE.open("w", encoding="utf-8") as file:
        json.dump(config, file, indent=4)

    return True

def load_config():
    """Load configuration from the JSON file."""

    if not CONFIG_FILE.exists():
        save_config(deepcopy(DEFAULT_CONFIG))
        return deepcopy(DEFAULT_CONFIG)

    try:
        with CONFIG_FILE.open("r", encoding="utf-8") as file:
            config = json.load(file)

        validate_config(config)
        return config

    except (json.JSONDecodeError, ValueError) as error:
        raise ValueError(
            f"Unable to load ARXPSI configuration: {error}"
        ) from error

def get_config(section=None):
    """Get all settings or a particular configuration section."""

    config = load_config()

    if section is None:
        return config

    if section not in config:
        raise KeyError(f"Configuration section not found: {section}")

    return config[section]

def update_config(section, key, value):
    """Update one configuration setting."""

    config = load_config()

    if section not in config:
        raise KeyError(f"Unknown configuration section: {section}")

    if key not in config[section]:
        raise KeyError(f"Unknown configuration key: {key}")

    updated_config = deepcopy(config)
    updated_config[section][key] = value

    save_config(updated_config)

    return updated_config

def reset_config():
    """Restore the default configuration."""

    save_config(deepcopy(DEFAULT_CONFIG))
    return True
