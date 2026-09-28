"""Minimal API entry point; business workflows are added in subsequent phases."""

from fastapi import FastAPI

app = FastAPI(title="AAYVIR", version="0.1.0", description="Simulation-first defensive lab prototype")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": "simulation-only"}
