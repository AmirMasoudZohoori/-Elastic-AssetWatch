from collections import defaultdict
from datetime import timedelta

from django.db import transaction
from django.db.models import Exists, OuterRef
from django.utils import timezone

from .elastic import ElasticError, elastic_client
from .models import Alert, Asset, Dataset, Monitor, Observation, SyncState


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


def import_new_senders(dataset):
    existing = Monitor.objects.filter(dataset=dataset, identity=OuterRef("identity"))
    found = list(Observation.objects.filter(dataset=dataset).filter(~Exists(existing)))
    possible_assets = defaultdict(set)
    for identity, asset_id in Monitor.objects.filter(
        identity__in={item.identity for item in found}, asset__kind=dataset.kind,
    ).values_list("identity", "asset_id"):
        possible_assets[identity].add(asset_id)

    imported = 0
    for item in found:
        matches = possible_assets[item.identity]
        if len(matches) > 1:
            continue
        if matches:
            asset_id = next(iter(matches))
        else:
            asset_id = Asset.objects.create(name=item.identity[:200], kind=dataset.kind).pk
        _, created = Monitor.objects.get_or_create(
            asset_id=asset_id, dataset=dataset, defaults={"identity": item.identity, "last_seen": item.last_seen},
        )
        imported += created
    return imported


def sync_dataset(client, dataset, full_scan=False):
    now = timezone.now()
    lookback = timedelta(hours=dataset.discovery_hours)
    scan_start = now - lookback
    full_scan = full_scan or dataset.last_success is None
    if not full_scan:
        scan_start = max(scan_start, dataset.last_success - timedelta(minutes=10))
    seen = dict(client.observations(dataset, scan_start, now, full_scan))
    with transaction.atomic():
        current = Dataset.objects.get(pk=dataset.pk)
        if current.query_revision != dataset.query_revision or not current.enabled:
            return None
        previous = dict(Observation.objects.filter(dataset=dataset, identity__in=seen).values_list("identity", "last_seen"))
        Observation.objects.bulk_create([
            Observation(dataset=dataset, identity=identity, last_seen=last)
            for identity, last in seen.items() if identity not in previous or last > previous[identity]
        ], update_conflicts=True, unique_fields=["dataset", "identity"], update_fields=["last_seen"], batch_size=500)
        Observation.objects.filter(dataset=dataset, last_seen__lt=now - lookback).delete()
        imported = import_new_senders(current) if current.auto_import else 0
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
        current.sync_note = (
            f"Matching senders: {len(seen)}. Feeds added: {imported}."
            if seen else "No matching senders in the scan window. Check the index pattern, filter, and timestamp."
        )
        current.save(update_fields=["last_success", "sync_error", "sync_note"])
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
    return len(seen), imported


def run_sync(connection, full_scan=False):
    state, _ = SyncState.objects.get_or_create(pk=1)
    started = timezone.now()
    SyncState.objects.filter(pk=1).update(started_at=started, summary="Sync in progress")
    datasets = list(Dataset.objects.filter(enabled=True))
    succeeded = senders = imported = failed = 0
    expected_errors = (ElasticError, KeyError, TypeError, ValueError, AttributeError, OSError)
    errors = []

    def describe(exc):
        return str(exc) if isinstance(exc, ElasticError) else "Unable to process the service response or connection settings."

    try:
        with elastic_client(connection) as elastic:
            try:
                elastic.version()
            except expected_errors as exc:
                errors.append(describe(exc))
                for dataset in datasets:
                    Dataset.objects.filter(pk=dataset.pk, query_revision=dataset.query_revision).update(sync_error=errors[-1])
            else:
                for dataset in datasets:
                    try:
                        result = sync_dataset(elastic, dataset, full_scan)
                        if result is not None:
                            found, added = result
                            senders += found
                            imported += added
                            succeeded += 1
                    except expected_errors as exc:
                        failed += 1
                        Dataset.objects.filter(pk=dataset.pk, query_revision=dataset.query_revision).update(sync_error=describe(exc))
    except expected_errors as exc:
        errors.append(describe(exc))
        for dataset in datasets:
            Dataset.objects.filter(pk=dataset.pk, query_revision=dataset.query_revision).update(sync_error=errors[-1])
    summary = f"Datasets checked: {succeeded} of {len(datasets)}. Sender matches: {senders}. Feeds added: {imported}."
    if failed:
        summary += f" Failed checks: {failed}. Open Datasets for details."
    if errors:
        summary += " " + " · ".join(errors)
    SyncState.objects.filter(pk=state.pk).update(finished_at=timezone.now(), summary=summary)
    return summary
