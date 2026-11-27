"""Start MailForensics locally:  python run.py   then open http://127.0.0.1:8000"""
import os

import uvicorn

if __name__ == "__main__":
    port = int(os.environ.get("MF_PORT", "8000"))
    # Bind to localhost only: the tool is a local lab system, not exposed to the network.
    uvicorn.run("app.main:create_app", factory=True, host="127.0.0.1", port=port, log_level="info")
