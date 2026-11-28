from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from app.database import Base, engine, SessionLocal
from app.routers.api import router
from app.seed import seed_demo
from app.config import settings

Base.metadata.create_all(bind=engine)
with SessionLocal() as db:
    if settings.demo_mode:
        seed_demo(db)

app = FastAPI(title="SentinelX SOC Platform", version="1.0.0",
              description="Learning SOC dashboard with demo telemetry and Wazuh alert ingestion.")
app.include_router(router)
STATIC = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=STATIC), name="static")

@app.get("/")
def home():
    return FileResponse(STATIC / "index.html")
