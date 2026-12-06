"""Background scan jobs for the web console.

A scan is a job, never a blocking request: the job's queue carries UI
events to the SSE stream, and its cancel token is checked by the engine
between modules.
"""

from __future__ import annotations

import queue
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class Job:
    id: str
    label: str
    queue: "queue.Queue[dict]" = field(default_factory=queue.Queue)
    cancel_token: threading.Event = field(default_factory=threading.Event)
    status: str = "queued"  # queued | running | finished | cancelled | error
    scan_id: int = 0
    error: str = ""

    def emit(self, payload: dict) -> None:
        self.queue.put(payload)

    def to_dict(self) -> dict:
        return {"id": self.id, "label": self.label, "status": self.status,
                "scan_id": self.scan_id, "error": self.error}


class JobManager:
    def __init__(self, max_workers: int = 1) -> None:
        self._executor = ThreadPoolExecutor(max_workers=max_workers,
                                            thread_name_prefix="reconforge-job")
        self._lock = threading.Lock()
        self._jobs: dict[str, Job] = {}

    def submit(self, label: str,
               runner: Callable[[Job], None]) -> Job:
        job = Job(id=uuid.uuid4().hex[:12], label=label)
        with self._lock:
            self._jobs[job.id] = job

        def _wrap() -> None:
            job.status = "running"
            try:
                runner(job)
            except Exception as exc:  # job boundary: surface, never crash server
                job.status = "error"
                job.error = f"{type(exc).__name__}: {exc}"
                job.emit({"type": "job_error", "error": job.error,
                          "scan_id": job.scan_id})
            else:
                if job.cancel_token.is_set() and job.status == "running":
                    job.status = "cancelled"
                elif job.status == "running":
                    job.status = "finished"

        self._executor.submit(_wrap)
        return job

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            return self._jobs.get(job_id)

    def all(self) -> list[Job]:
        with self._lock:
            return list(self._jobs.values())

    def cancel(self, job_id: str) -> Job | None:
        job = self.get(job_id)
        if job is not None:
            job.cancel_token.set()
        return job

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
