"""Single-process local demo only. Compose runs the worker separately."""
import os
import threading
from pathlib import Path
from contextlib import asynccontextmanager

for line in Path(".env").read_text().splitlines():
    if "=" in line and not line.startswith("#"):
        key, value = line.split("=", 1)
        os.environ[key] = value
os.environ["DATABASE_URL"] = "sqlite:///sentinel.db"
os.environ["MODEL_DIR"] = "models"

import uvicorn
from api import app, lifespan
from worker import step

@asynccontextmanager
async def local_lifespan(app):
    async with lifespan(app):
        stop = threading.Event()
        def run():
            while not stop.is_set():
                if not step():
                    stop.wait(.5)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(5)

if __name__ == "__main__":
    app.router.lifespan_context = local_lifespan
    uvicorn.run(app, host="127.0.0.1", port=8000)

