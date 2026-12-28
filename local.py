"""Single-process local demo only. Compose runs the worker separately."""
import logging
import os
import threading
from pathlib import Path
from contextlib import asynccontextmanager

for line in Path(".env").read_text(encoding="utf-8").splitlines():
    stripped = line.strip()
    if "=" in stripped and not stripped.startswith("#"):
        key, value = stripped.split("=", 1)
        os.environ[key.strip()] = value
os.environ["DATABASE_URL"] = "sqlite:///sentinel.db"
os.environ["MODEL_DIR"] = "models"
port = int(os.getenv("API_PORT", "8000"))
if not 1 <= port <= 65535:
    raise RuntimeError("Invalid API_PORT")

import uvicorn
from sqlalchemy import event
from sqlalchemy.exc import SQLAlchemyError
from api import app, lifespan
from db import engine
from worker import step

@event.listens_for(engine, "connect")
def _configure_sqlite(dbapi_connection, _):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA busy_timeout=30000")
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.close()

@asynccontextmanager
async def local_lifespan(app):
    async with lifespan(app):
        stop = threading.Event()
        def run():
            while not stop.is_set():
                try:
                    if not step():
                        stop.wait(.5)
                except SQLAlchemyError as exc:
                    logging.warning("Local worker retrying after %s", type(exc).__name__)
                    stop.wait(1)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(5)

if __name__ == "__main__":
    app.router.lifespan_context = local_lifespan
    uvicorn.run(app, host="127.0.0.1", port=port, server_header=False)

