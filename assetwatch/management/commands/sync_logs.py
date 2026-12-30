import logging
import time
from datetime import timedelta

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import close_old_connections
from django.utils import timezone

from assetwatch.models import Connection, SyncState
from assetwatch.monitoring import run_sync


logger = logging.getLogger("assetwatch.sync")


class Command(BaseCommand):
    help = "Run the AssetWatch sync worker or run a single cycle with --once."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true")

    def handle(self, *args, **options):
        try:
            import fcntl
        except ImportError as exc:
            raise CommandError("The sync worker requires Linux, macOS or WSL.") from exc
        with (settings.DATA_DIR / "worker.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise CommandError("A sync worker is already running for this installation.") from exc
            logger.info("AssetWatch sync worker started. Data directory: %s", settings.DATA_DIR)
            while True:
                close_old_connections()
                connection = Connection.objects.filter(pk=1).first()
                state, _ = SyncState.objects.get_or_create(pk=1)
                now = timezone.now()
                if not state.worker_seen_at or now - state.worker_seen_at >= timedelta(seconds=5):
                    SyncState.objects.filter(pk=state.pk).update(worker_seen_at=now)
                if options["once"]:
                    if not connection or not connection.elastic_url:
                        raise CommandError("Configure Elasticsearch in Settings first.")
                    if not run_sync(connection, full_scan=True, requested_at=state.requested_at):
                        raise CommandError("Sync reported errors. See the messages above.")
                    return
                if connection and connection.elastic_url:
                    scheduled = connection.enabled and (
                        not state.finished_at or now >= state.finished_at + timedelta(minutes=connection.interval_minutes)
                    )
                    if state.requested_at or scheduled:
                        run_sync(connection, full_scan=bool(state.requested_at), requested_at=state.requested_at)
                time.sleep(2)
