"""
config.py - Central settings for the Linux Firewall Manager.

Every other file imports its settings from here, so if you ever want to change
a file location or a time limit, this is the only place you need to edit.
"""

from pathlib import Path

APP_NAME = "Linux Firewall Manager"
APP_VERSION = "1.0.0"

# The folder that contains this config.py file (the project root).
BASE_DIR = Path(__file__).resolve().parent

# Where the activity log is written.
LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "firewall_manager.log"

# Where DEMO mode remembers its fake firewall between runs.
DATA_DIR = BASE_DIR / "data"
DEMO_STATE_FILE = DATA_DIR / "demo_state.json"

# How long (in seconds) we wait for one UFW command before giving up.
COMMAND_TIMEOUT_SECONDS = 30

# How many log lines the "View activity log" menu option shows.
LOG_LINES_TO_SHOW = 20
