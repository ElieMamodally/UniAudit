"""Application Celery : file d'audits, rapports, purge et déclenchement des planifications."""
from __future__ import annotations

from celery import Celery
from uniaudit_api.config import get_settings

s = get_settings()
celery = Celery("uniaudit", broker=s.redis_url, backend=s.redis_url, include=["uniaudit_worker.tasks"])
celery.conf.update(
    task_serializer="json", accept_content=["json"], result_serializer="json", timezone="UTC",
    task_acks_late=True, worker_prefetch_multiplier=1, task_time_limit=3600, task_soft_time_limit=3300,
    task_always_eager=s.celery_eager, task_eager_propagates=True,
    beat_schedule={
        "dispatch-schedules": {"task": "uniaudit.dispatch_due_schedules", "schedule": 60.0},
        "purge": {"task": "uniaudit.purge", "schedule": 24 * 3600.0},
        "expire-ownership": {"task": "uniaudit.ownership_expiry", "schedule": 6 * 3600.0},
    },
)
