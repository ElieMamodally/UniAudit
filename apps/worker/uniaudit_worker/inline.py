"""Exécution intégrée à l'API (UNIAUDIT_INLINE_WORKER) pour un hébergement à un seul service.

Remplace Celery, beat et Redis : un petit pool de threads exécute les audits, un thread déclenche
les tâches périodiques. Une seule instance de l'API doit tourner dans ce mode.
"""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import update
from uniaudit_api.db import session_scope
from uniaudit_api.deps import now
from uniaudit_api.models import AuditRun

log = logging.getLogger("uniaudit.inline")
_pool: ThreadPoolExecutor | None = None
_stop = threading.Event()


def submit(run_id: str, org_id: str) -> None:
    from .tasks import run_audit

    if _pool is None:
        raise RuntimeError("exécution intégrée non démarrée")
    _pool.submit(run_audit, run_id, org_id)


def recover_interrupted() -> int:
    """Un redémarrage perd la file en mémoire : sans cela, ces audits bloqueraient leurs cibles."""
    with session_scope(platform=True) as db:
        res = db.execute(update(AuditRun).where(AuditRun.status.in_(["queued", "running"])).values(
            status="failed", error="interrompu par un redémarrage du service", finished_at=now()))
        return getattr(res, "rowcount", 0)


def _loop() -> None:
    from . import tasks

    # (tâche, période en secondes) ; tout est dû au réveil, l'instance ayant pu être en veille
    jobs = [(tasks.dispatch_due_schedules, 60), (tasks.ownership_expiry, 6 * 3600), (tasks.purge, 24 * 3600)]
    due = [0.0] * len(jobs)
    while not _stop.is_set():
        for i, (job, period) in enumerate(jobs):
            if time.monotonic() >= due[i]:
                due[i] = time.monotonic() + period
                try:
                    job()
                except Exception:
                    log.exception("tâche périodique en échec : %s", job.name)
        _stop.wait(30)


def start() -> None:
    global _pool
    _stop.clear()
    recover_interrupted()
    _pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="audit")
    threading.Thread(target=_loop, name="scheduler", daemon=True).start()


def stop() -> None:
    global _pool
    _stop.set()
    if _pool is not None:
        _pool.shutdown(wait=False, cancel_futures=True)
        _pool = None
