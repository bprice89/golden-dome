"""`python -m gd.mission`: serve mission control on 127.0.0.1:8900."""
import uvicorn

from gd.config import load_settings
from gd.connectors.wazuh import WazuhConnector
from gd.mission.app import create_app
from gd.mission.lab import LabInspector

if __name__ == "__main__":
    s = load_settings()
    app = create_app(s, LabInspector(), WazuhConnector(s.indexer_url, s.indexer_user, s.indexer_password))
    uvicorn.run(app, host="127.0.0.1", port=8900, log_level="warning", server_header=False)
