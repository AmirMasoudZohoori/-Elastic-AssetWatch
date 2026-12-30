from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .elastic import ElasticError, clients, parse_date
from .models import Alert, Connection, Dataset, FleetAgent, Monitor, Observation, SyncState


def interval_for(monitor):
    return timedelta(minutes=monitor.threshold_minutes or monitor.dataset.threshold_minutes)


def condition(monitor):
    if not (monitor.enabled and monitor.asset.active and monitor.dataset.enabled):
        return "paused"
    if not monitor.checked_at or monitor.dataset.sync_error:
        return "unknown"
    if monitor.checked_at - (monitor.last_seen or monitor.created_at) >= interval_for(monitor):
        return "silent" if monitor.last_seen else "never"
    return "active" if monitor.last_seen else "pending"


def close_alerts(monitors, reason):
    Alert.objects.filter(monitor__in=monitors, resolved_at__isnull=True).update(
        resolved_at=timezone.now(), resolution=reason,
    )


def sync_dataset(client, dataset):
    now = timezone.now()
    lookback = timedelta(hours=dataset.discovery_hours)
    scan_start = now - lookback
    if dataset.last_success:
        scan_start = max(scan_start, dataset.last_success - timedelta(minutes=10))
    seen = dict(client.observations(dataset, scan_start, now))
    with transaction.atomic():
        current = Dataset.objects.get(pk=dataset.pk)
        if current.query_revision != dataset.query_revision or not current.enabled:
            return False
        previous = dict(Observation.objects.filter(dataset=dataset, identity__in=seen).values_list("identity", "last_seen"))
        Observation.objects.bulk_create([
            Observation(dataset=dataset, identity=identity, last_seen=last)
            for identity, last in seen.items() if identity not in previous or last > previous[identity]
        ], update_conflicts=True, unique_fields=["dataset", "identity"], update_fields=["last_seen"], batch_size=500)
        Observation.objects.filter(dataset=dataset, last_seen__lt=now - lookback).delete()
        monitors = list(current.monitors.filter(enabled=True, asset__active=True).select_related("asset", "dataset"))
        cached = dict(Observation.objects.filter(
            dataset=dataset, identity__in={monitor.identity for monitor in monitors},
        ).values_list("identity", "last_seen"))
        open_alerts = {alert.monitor_id for alert in Alert.objects.filter(
            monitor__in=monitors, resolved_at__isnull=True,
        )}
        raised, recovered = [], []
        current.last_success = now
        current.sync_error = ""
        current.save(update_fields=["last_success", "sync_error"])
        for monitor in monitors:
            monitor.dataset = current
            last = cached.get(monitor.identity)
            if last and (not monitor.last_seen or last > monitor.last_seen):
                monitor.last_seen = last
            monitor.checked_at = now
            status = condition(monitor)
            if status in ("silent", "never") and monitor.pk not in open_alerts:
                raised.append(Alert(
                    monitor=monitor, identity=monitor.identity, last_seen_at_open=monitor.last_seen,
                    reason=status, opened_at=now,
                ))
            elif status == "active" and monitor.pk in open_alerts:
                recovered.append(monitor)
        Monitor.objects.bulk_update(monitors, ["last_seen", "checked_at"], batch_size=500)
        Alert.objects.bulk_create(raised, batch_size=500)
        close_alerts(recovered, "resumed")
    return True


def sync_fleet(client, connection):
    now = timezone.now()
    agents = {}
    for item in client.agents():
        key = item["id"]
        host = (item.get("local_metadata") or {}).get("host") or {}
        agents[key] = FleetAgent(
            agent_id=key, hostname=(host.get("hostname") or host.get("name") or key)[:200],
            status=item["status"], last_checkin=parse_date(item.get("last_checkin")), observed_at=now,
        )
    with transaction.atomic():
        current = Connection.objects.get(pk=connection.pk)
        if (current.kibana_url, current.kibana_secret, current.ca_pem) != (
            connection.kibana_url, connection.kibana_secret, connection.ca_pem,
        ):
            return
        FleetAgent.objects.bulk_create(
            agents.values(), update_conflicts=True, unique_fields=["agent_id"],
            update_fields=["hostname", "status", "last_checkin", "observed_at"], batch_size=500,
        )
        FleetAgent.objects.exclude(observed_at=now).delete()
        SyncState.objects.filter(pk=1).update(fleet_success=now, fleet_error="")


def run_sync(connection):
    state, _ = SyncState.objects.get_or_create(pk=1)
    started = timezone.now()
    SyncState.objects.filter(pk=1).update(started_at=started, summary="Sync in progress")
    datasets = list(Dataset.objects.filter(enabled=True))
    succeeded = 0
    expected_errors = (ElasticError, KeyError, TypeError, ValueError, AttributeError, OSError)
    errors = []

    def describe(exc):
        return str(exc) if isinstance(exc, ElasticError) else "Unable to process the service response or connection settings."

    try:
        with clients(connection) as (elastic, kibana):
            try:
                elastic.version()
            except expected_errors as exc:
                errors.append(describe(exc))
                for dataset in datasets:
                    Dataset.objects.filter(pk=dataset.pk, query_revision=dataset.query_revision).update(sync_error=errors[-1])
            else:
                for dataset in datasets:
                    try:
                        succeeded += int(sync_dataset(elastic, dataset))
                    except expected_errors as exc:
                        Dataset.objects.filter(pk=dataset.pk, query_revision=dataset.query_revision).update(sync_error=describe(exc))
            if kibana:
                try:
                    sync_fleet(kibana, connection)
                except expected_errors as exc:
                    if Connection.objects.filter(pk=connection.pk, kibana_url=connection.kibana_url,
                                                 kibana_secret=connection.kibana_secret, ca_pem=connection.ca_pem).exists():
                        SyncState.objects.filter(pk=1).update(fleet_error=describe(exc))
                    errors.append("Fleet error")
    except expected_errors as exc:
        errors.append(describe(exc))
        for dataset in datasets:
            Dataset.objects.filter(pk=dataset.pk, query_revision=dataset.query_revision).update(sync_error=errors[-1])
    summary = f"Checked {succeeded} of {len(datasets)} datasets."
    if errors:
        summary += " " + " · ".join(errors)
    SyncState.objects.filter(pk=state.pk).update(finished_at=timezone.now(), summary=summary)
    return summary
