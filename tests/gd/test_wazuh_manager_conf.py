"""The manager runs no shell commands of its own: each one is a shell in a container, which Falco flags."""
import xml.etree.ElementTree as ET
from pathlib import Path

CONF = Path(__file__).resolve().parents[2] / "lab/wazuh/config/wazuh_manager.conf"


def test_manager_has_no_command_monitors():
    # ossec.conf is several root elements in a row; wrap to parse.
    root = ET.fromstring(f"<r>{CONF.read_text()}</r>")
    commands = [lf.findtext("command") for lf in root.iter("localfile")
                if lf.findtext("log_format") in ("command", "full_command")]
    assert commands == []
