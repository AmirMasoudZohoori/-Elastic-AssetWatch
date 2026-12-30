import logging
from collections import defaultdict
from datetime import timedelta

from django.db import transaction
from django.db.models import Exists, OuterRef
from django.utils import timezone

from .elastic import ElasticError, elastic_client
from .models import Alert, Asset, Dataset, Monitor, Observation, SyncState


logger = logging.getLogger("assetwatch.sync")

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


def sender_profile(dataset, identity, document):
    import ipaddress
    def values(field):
        value = document.get(field)
        if value is None:
            value = document
            for part in field.split('.'):
                value = value.get(part) if isinstance(value, dict) else None
        return [str(v).strip() for v in (value if isinstance(value, list) else [value]) if v]
    field = dataset.identity_field
    if field.startswith('observer.'):
        names, ips = ('observer.name', 'observer.hostname'), ('observer.ip',)
    elif field.startswith('log.'):
        names, ips = ('log.syslog.hostname',), ()
    else:
        names, ips = ('host.name', 'host.hostname', 'agent.name'), ('host.ip',)
    name = next((v for f in names for v in values(f)), identity)
    addresses = []
    for value in [v for f in ips for v in values(f)] + [identity]:
        try:
            ip = ipaddress.ip_address(value)
            if not (ip.is_loopback or ip.is_unspecified or ip.is_link_local):
                addresses.append(str(ip))
        except ValueError:
            pass
    return name[:200], next(iter(addresses), '')


def import_new_senders(dataset, details=None):
    details = details if isinstance(details, dict) else {}
    assets = list(Asset.objects.all())
    tracked = {m.identity: m for m in dataset.monitors.select_related('asset')}
    imported = 0
    for item in Observation.objects.filter(dataset=dataset):
        name, address = sender_profile(dataset, item.identity, details.get(item.identity, {}))
        if item.identity in tracked:
            asset = tracked[item.identity].asset
        else:
            matches = [a for a in assets if (a.name.casefold() == name.casefold() or
                       a.name.casefold() == item.identity.casefold() or
                       (address and a.address == address)) and
                       (a.kind == dataset.kind or Asset.Kind.OTHER in (a.kind, dataset.kind)) and
                       not (address and a.address and a.address != address)]
            if len(matches) > 1:
                logger.warning('%s: ambiguous sender %s; not merged automatically', dataset.name, item.identity)
                continue
            asset = matches[0] if matches else Asset.objects.create(name=name, address=address, kind=dataset.kind)
            if not matches:
                assets.append(asset)
            monitor, created = Monitor.objects.get_or_create(asset=asset, dataset=dataset,
                defaults={'identity': item.identity, 'last_seen': item.last_seen})
            if not created and monitor.identity != item.identity:
                logger.warning('%s: multiple identities for asset %s; keeping existing feed', dataset.name, asset.pk)
                continue
            imported += created
        if address and not asset.address:
            asset.address = address
            asset.save(update_fields=['address'])
    return imported


def sync_dataset(client, dataset, full_scan=False):
    now = timezone.now()
    lookback = timedelta(hours=dataset.discovery_hours)
    scan_start = now - lookback
    full_scan = full_scan or dataset.last_success is None
    if not full_scan:
        scan_start = max(scan_start, dataset.last_success - timedelta(minutes=10))
    try:
        seen = dict(client.observations(dataset, scan_start, now, full_scan))
    except ElasticError as exc:
        if not (dataset.auto_import and not dataset.monitors.exists() and 'no usable sender' in str(exc)):
            raise
        seen = {}
    original_field = dataset.identity_field
    if not seen and dataset.auto_import and not dataset.monitors.exists():
        times, fields, _ = client.source_fields(dataset.index_pattern)
        for field in fields:
            if field in (original_field, 'source.ip', 'agent.id', 'log.source.address'):
                continue
            dataset.identity_field = field
            try:
                seen = dict(client.observations(dataset, now-lookback, now, True))
            except ElasticError:
                continue
            if seen:
                break
        if not seen:
            dataset.identity_field = original_field
    details = getattr(client, 'sender_details', {})
    with transaction.atomic():
        current = Dataset.objects.get(pk=dataset.pk)
        if current.query_revision != dataset.query_revision or not current.enabled:
            return None
        if dataset.identity_field != original_field:
            current.identity_field = dataset.identity_field
            current.save(update_fields=['identity_field'])
            Observation.objects.filter(dataset=current).delete()
        previous = dict(Observation.objects.filter(dataset=dataset, identity__in=seen).values_list("identity", "last_seen"))
        Observation.objects.bulk_create([
            Observation(dataset=dataset, identity=identity, last_seen=last)
            for identity, last in seen.items() if identity not in previous or last > previous[identity]
        ], update_conflicts=True, unique_fields=["dataset", "identity"], update_fields=["last_seen"], batch_size=500)
        Observation.objects.filter(dataset=dataset, last_seen__lt=now - lookback).delete()
        imported = import_new_senders(current, details) if current.auto_import else 0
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
        if seen and not current.auto_import:
            current.sync_note += " Auto-import is off. Review untracked senders in Discovery."
            logger.info("%s: auto-import is off. Review untracked senders in Discovery.", current.name)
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


def sync_error_message(exc):
    if isinstance(exc, ElasticError):
        return str(exc)
    return f"Unable to complete the check ({type(exc).__name__}). Check the worker and dataset configuration."


def bootstrap_datasets(client):
    """Discover new sources without overriding existing dataset settings."""
    errors = []
    existing = set(Dataset.objects.values_list("index_pattern", flat=True))
    for source, label in client.log_sources():
        if source in existing:
            continue
        if source.startswith('.') or label == 'Alias':
            continue
        try:
            times, senders, _ = client.source_fields(source)
            # Traffic source IP and agent ID are not reliable device identities.
            senders = [f for f in senders if f not in ('source.ip', 'agent.id', 'log.source.address')]
            if not times or not senders:
                continue
            candidate = Dataset(name=source[:150], index_pattern=source,
                                kind=Asset.Kind.SYSLOG if any(x in source.lower() for x in ("syslog", "fortinet", "cisco", "firewall")) else Asset.Kind.OTHER, identity_field=senders[0],
                                time_field=times[0], auto_import=True)
            if candidate.kind == Asset.Kind.SYSLOG:
                senders.sort(key=lambda f: 0 if f.startswith(('observer.', 'log.syslog.')) else 1)
            now = timezone.now()
            for field in senders:
                candidate.identity_field = field
                try:
                    observations = dict(client.observations(candidate, now-timedelta(days=7), now, True))
                except ElasticError:
                    continue
                if observations:
                    with transaction.atomic():
                        Dataset.objects.get_or_create(name=candidate.name, defaults={
                            'index_pattern': source, 'kind': candidate.kind,
                            'identity_field': field, 'time_field': times[0], 'auto_import': True,
                        })
                    break
            else:
                errors.append(f'{source}: no readable recent sender data')
        except Exception as exc:
            errors.append(f'{source}: {sync_error_message(exc)}')
    return errors


def run_sync(connection, full_scan=False, requested_at=None):
    state, _ = SyncState.objects.get_or_create(pk=1)
    records = SyncState.objects.filter(pk=state.pk)
    started = timezone.now()
    datasets = list(Dataset.objects.filter(enabled=True))
    succeeded = senders = imported = 0
    errors = []
    last_heartbeat = started

    def heartbeat():
        nonlocal last_heartbeat
        now = timezone.now()
        if now - last_heartbeat >= timedelta(seconds=5):
            records.update(worker_seen_at=now)
            last_heartbeat = now

    def progress(message):
        records.update(summary=message, worker_seen_at=timezone.now())
        logger.info("%s", message)

    records.update(started_at=started, last_error="")
    scan = "full lookback" if full_scan else "incremental"
    progress(f"Sync started ({scan}). Enabled datasets: {len(datasets)}.")
    try:
        progress("Connecting to Elasticsearch.")
        with elastic_client(connection) as elastic:
            elastic.on_request = heartbeat
            version = elastic.version()
            logger.info("Connected to Elasticsearch %s.", version)
            if not Dataset.objects.exists() or datasets:
                progress("Automatically discovering readable log sources.")
                try:
                    errors.extend(bootstrap_datasets(elastic))
                except ElasticError as exc:
                    errors.append(str(exc))
                datasets = list(Dataset.objects.filter(enabled=True))
            if not datasets:
                raise ElasticError("No enabled datasets with usable recent sender data. Check index permissions, mappings or disabled datasets.")
            for number, dataset in enumerate(datasets, start=1):
                progress(f"Checking dataset {number}/{len(datasets)}: {dataset.name}")
                try:
                    result = sync_dataset(elastic, dataset, full_scan)
                except Exception as exc:
                    error = sync_error_message(exc)
                    Dataset.objects.filter(pk=dataset.pk, query_revision=dataset.query_revision).update(sync_error=error)
                    detail = f"{dataset.name}: {error}"
                    errors.append(detail)
                    logger.error("%s", detail)
                else:
                    if result is None:
                        logger.info("%s changed during sync and was skipped.", dataset.name)
                        continue
                    found, added = result
                    senders += found
                    imported += added
                    succeeded += 1
                    logger.info("%s: sender matches %d, monitored feeds added %d.", dataset.name, found, added)
    except Exception as exc:
        error = sync_error_message(exc)
        errors.append(error)
        logger.error("Sync failed: %s", error)
        for dataset in datasets:
            Dataset.objects.filter(pk=dataset.pk, query_revision=dataset.query_revision).update(sync_error=error)

    summary = f"Datasets checked: {succeeded} of {len(datasets)}. Sender matches: {senders}. Feeds added: {imported}."
    if errors:
        summary += f" Errors: {len(errors)}."
    finished = timezone.now()
    with transaction.atomic():
        records.update(finished_at=finished, worker_seen_at=finished, summary=summary, last_error=errors[0] if errors else "")
        if requested_at:
            records.filter(requested_at=requested_at).update(requested_at=None)
    logger.info("Sync finished. %s", summary)
    return not errors
