"""`python -m gd.attack`: serve the attack console on 127.0.0.1:8901."""
import uvicorn

from gd.attack.app import PORT, create_app

if __name__ == "__main__":
    uvicorn.run(create_app(), host="127.0.0.1", port=PORT, log_level="warning", server_header=False)
