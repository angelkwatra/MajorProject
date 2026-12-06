import asyncio
import contextlib
import os
from contextlib import asynccontextmanager
# pyrefly: ignore[missing-import]
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

load_dotenv(os.path.join(os.path.dirname(__file__), "../.env"))

from app.api.routes import execute_cloudtrail_sync, router


async def _cloudtrail_background_worker(interval_seconds: int):
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await asyncio.to_thread(execute_cloudtrail_sync, create_replay_if_missing=False)
        except Exception as exc:
            print(f"Background CloudTrail poller error: {exc}")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    interval = int(os.getenv("CLOUDTRAIL_POLL_INTERVAL_SECONDS", "45"))
    task = None
    if interval > 0:
        task = asyncio.create_task(_cloudtrail_background_worker(interval))
    try:
        yield
    finally:
        if task:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task


app = FastAPI(title="Cloud Activity Anomaly Detection API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)
