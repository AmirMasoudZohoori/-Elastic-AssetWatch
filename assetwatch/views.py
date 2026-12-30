import csv
from collections import Counter, defaultdict
from datetime import timedelta
from functools import wraps

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import AdminPasswordChangeForm
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Count, F, Max, Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from .elastic import ElasticError, clients
from .forms import AccountCreateForm, AccountEditForm, AssetForm, ConnectionForm, DatasetForm, MonitorForm
from .models import Alert, Asset, Connection, Dataset, FleetAgent, Monitor, Observation, SyncState, User
from .monitoring import close_alerts, condition

STATUS = {"active": "Receiving", "silent": "Log delivery stopped", "never": "No logs received",
          "pending": "Initial grace period", "unknown": "Unknown", "paused": "Paused"}


def role(required):
    def decorate(view):
        @login_required
        @wraps(view)
        def guarded(request, *args, **kwargs):
            if not getattr(request.user, f"can_{required}"):
                raise PermissionDenied
            return view(request, *args, **kwargs)
        return guarded
    return decorate


def page(request, queryset, size=30):
    return Paginator(queryset, size).get_page(request.GET.get("page"))


def form_page(request, form, title, back, eyebrow, extra=None):
    return render(request, "assetwatch/form.html", {
        "form": form, "title": title, "back": back, "eyebrow": eyebrow, **(extra or {}),
    })


def sync_context():
    state = SyncState.objects.filter(pk=1).first()
    connection = Connection.objects.filter(pk=1).first()
    now = timezone.now()
    freshness = timedelta(minutes=max(15, 2 * connection.interval_minutes) if connection else 15)
    stale = not state or not state.finished_at or now - state.finished_at > freshness
    return {"sync": state, "connection": connection, "sync_stale": stale, "now": now, "freshness": freshness}


def row_status(monitor, context):
    status = condition(monitor)
    if status != "paused" and (
        context["sync_stale"] or (monitor.checked_at and
        context["now"] - monitor.checked_at > context["freshness"])
    ):
        return "unknown"
    return status


@login_required
def dashboard(request):
    context = sync_context()
    counts = Counter()
    groups = defaultdict(list)
    last_received = None
    monitored = Monitor.objects.filter(enabled=True, asset__active=True, dataset__enabled=True).select_related("asset", "dataset")
    for monitor in monitored.iterator():
        status = row_status(monitor, context)
        counts[status] += 1
        groups[monitor.dataset.name].append(status)
        if monitor.last_seen and (not last_received or monitor.last_seen > last_received):
            last_received = monitor.last_seen
    total = sum(counts.values())
    active = counts["active"]
    attention = counts["silent"] + counts["never"]
    open_alerts = Alert.objects.filter(resolved_at__isnull=True)
    stats = [
        {"name": "Active assets", "value": Asset.objects.filter(active=True).count(), "icon": "▣", "style": "mint", "note": "Asset inventory"},
        {"name": "Active datasets", "value": Dataset.objects.filter(enabled=True).count(), "icon": "◫", "style": "blue", "note": "Configured in Elastic"},
        {"name": "Receiving", "value": active, "icon": "∿", "style": "mint", "note": f"Of {total} monitored feeds"},
        {"name": "Open alerts", "value": open_alerts.count(), "icon": "!", "style": "amber", "note": "Needs attention"},
    ]
    dataset_rows = []
    for name in sorted(groups):
        values = groups[name]
        count_active = values.count("active")
        count_issue = values.count("silent") + values.count("never")
        dataset_rows.append({"name": name, "total": len(values), "active": count_active, "issues": count_issue,
                             "percent": round(100 * count_active / len(values))})
    newest = monitored.order_by(F("last_seen").desc(nulls_last=True), "pk")[:5]
    recent_paths = coverage_rows(newest, context)
    return render(request, "assetwatch/dashboard.html", {
        **context, "stats": stats, "dataset_rows": dataset_rows[:8], "last_received": last_received,
        "recent_paths": recent_paths,
        "ratio": round(100 * active / total) if total else 0, "total": total, "active": active,
        "attention": attention, "other": total - active - attention,
        "active_angle": round(360 * active / total) if total else 0,
        "issue_angle": round(360 * (active + attention) / total) if total else 0,
        "latest": open_alerts.select_related("monitor__asset", "monitor__dataset")[:8],
    })


@login_required
def assets(request):
    query = request.GET.get("q", "").strip()
    kind = request.GET.get("kind", "")
    rows = Asset.objects.annotate(expected=Count("monitors", filter=Q(monitors__enabled=True, monitors__dataset__enabled=True)),
                                  last_seen=Max("monitors__last_seen")).order_by("name", "pk")
    if query:
        rows = rows.filter(Q(name__icontains=query) | Q(address__icontains=query) | Q(owner__icontains=query))
    if kind in Asset.Kind.values:
        rows = rows.filter(kind=kind)
    return render(request, "assetwatch/assets.html", {"page_obj": page(request, rows), "q": query,
                                                       "kind": kind, "kinds": Asset.Kind.choices})


@login_required
def asset_detail(request, pk):
    asset = get_object_or_404(Asset, pk=pk)
    fleet = FleetAgent.objects.filter(agent_id=asset.fleet_id).first() if asset.fleet_id else None
    ctx = sync_context()
    rows = []
    for monitor in asset.monitors.select_related("dataset", "asset").order_by("dataset__name"):
        status = row_status(monitor, ctx)
        rows.append((monitor, status, STATUS[status]))
    total = sum(status != "paused" for _, status, _ in rows)
    return render(request, "assetwatch/detail.html", {
        **ctx, "asset": asset, "rows": rows, "fleet": fleet, "total": total,
        "receiving": sum(status == "active" for _, status, _ in rows),
    })


@role("write")
def asset_edit(request, pk=None):
    asset = get_object_or_404(Asset, pk=pk) if pk else None
    form = AssetForm(request.POST if request.method == "POST" else None, instance=asset)
    if request.method == "POST" and form.is_valid():
        with transaction.atomic():
            asset = form.save()
            if "active" in form.changed_data:
                asset.monitors.update(checked_at=None)
                if not asset.active:
                    close_alerts(asset.monitors.all(), "paused")
        messages.success(request, "Asset saved.")
        return redirect("asset_detail", asset.pk)
    return form_page(request, form, "Edit asset" if pk else "New asset", "assets", "Assets")


@login_required
def datasets(request):
    rows = Dataset.objects.annotate(assignments=Count("monitors"), last_seen=Max("monitors__last_seen")).order_by("name", "pk")
    return render(request, "assetwatch/datasets.html", {"page_obj": page(request, rows)})


QUERY_FIELDS = {"kind", "index_pattern", "identity_field", "time_field", "filter_field", "filter_value", "discovery_hours"}


@role("write")
def dataset_edit(request, pk=None):
    dataset = get_object_or_404(Dataset, pk=pk) if pk else None
    with transaction.atomic():
        if pk and request.method == "POST":
            dataset = get_object_or_404(Dataset, pk=pk)
        form = DatasetForm(request.POST if request.method == "POST" else None, instance=dataset)
        if request.method == "POST" and form.is_valid():
            dataset = form.save(commit=False)
            query_changed = bool(QUERY_FIELDS.intersection(form.changed_data))
            if query_changed or "enabled" in form.changed_data:
                dataset.query_revision += 1
                dataset.last_success = None
                dataset.sync_error = ""
            dataset.save()
            if query_changed:
                Observation.objects.filter(dataset=dataset).delete()
                dataset.monitors.update(last_seen=None, checked_at=None, created_at=timezone.now())
                close_alerts(dataset.monitors.all(), "changed")
            elif "enabled" in form.changed_data or "threshold_minutes" in form.changed_data:
                dataset.monitors.update(checked_at=None)
                if not dataset.enabled:
                    close_alerts(dataset.monitors.all(), "paused")
            messages.success(request, "Dataset saved.")
            return redirect("datasets")
    return form_page(request, form, "Edit dataset" if pk else "New dataset", "datasets", "Datasets")


@role("write")
def monitor_edit(request, asset_pk, pk=None):
    asset = get_object_or_404(Asset, pk=asset_pk)
    monitor = get_object_or_404(asset.monitors, pk=pk) if pk else Monitor(asset=asset)
    form = MonitorForm(request.POST if request.method == "POST" else None, instance=monitor, asset=asset)
    if request.method == "POST" and form.is_valid():
        try:
            with transaction.atomic():
                monitor = form.save(commit=False)
                if pk:
                    current = Monitor.objects.get(pk=pk)
                    monitor.last_seen = current.last_seen
                    monitor.checked_at = current.checked_at
                    if set(form.changed_data) & {"identity", "enabled", "threshold_minutes"}:
                        monitor.checked_at = None
                    if "identity" in form.changed_data:
                        monitor.last_seen = None
                        monitor.created_at = timezone.now()
                        close_alerts(asset.monitors.filter(pk=pk), "changed")
                    elif not monitor.enabled:
                        close_alerts(asset.monitors.filter(pk=pk), "paused")
                else:
                    monitor.created_at = timezone.now()
                monitor.save()
        except IntegrityError:
            form.add_error("dataset", "This dataset is already linked to the asset.")
        else:
            messages.success(request, "Dataset monitoring saved.")
            return redirect("asset_detail", asset.pk)
    return form_page(request, form, "Configure dataset monitoring", "assets", asset.name)


@login_required
def discovery(request):
    query = request.GET.get("q", "").strip()
    tab = "fleet" if request.GET.get("tab") == "fleet" else "logs"
    if tab == "fleet":
        rows = FleetAgent.objects.exclude(agent_id__in=Asset.objects.exclude(fleet_id=None).values("fleet_id"))
        rows = rows.filter(Q(hostname__icontains=query) | Q(agent_id__icontains=query)).order_by("hostname", "pk")
    else:
        from django.db.models import Exists, OuterRef
        tracked = Monitor.objects.filter(dataset_id=OuterRef("dataset_id"), identity=OuterRef("identity"))
        rows = Observation.objects.filter(dataset__enabled=True).annotate(tracked=Exists(tracked)).filter(tracked=False)
        rows = rows.filter(Q(identity__icontains=query) | Q(dataset__name__icontains=query))
        rows = rows.select_related("dataset").order_by("-last_seen", "pk")
    return render(request, "assetwatch/discovery.html", {
        "tab": tab, "q": query, "page_obj": page(request, rows), "assets": Asset.objects.all() if request.user.can_write else [],
    })


@role("write")
@require_POST
def import_discovery(request, tab, pk):
    with transaction.atomic():
        asset_id = request.POST.get("asset", "")
        asset = get_object_or_404(Asset, pk=int(asset_id)) if asset_id.isdecimal() else None
        if tab == "fleet":
            candidate = get_object_or_404(FleetAgent, pk=pk)
            already = Asset.objects.filter(fleet_id=candidate.agent_id).first()
            if already:
                return redirect("asset_detail", already.pk)
            if asset and asset.fleet_id:
                messages.error(request, "The selected asset already has a Fleet agent.")
                return redirect("asset_detail", asset.pk)
            if not asset:
                asset = Asset(name=candidate.hostname, kind=Asset.Kind.AGENT)
            asset.fleet_id = candidate.agent_id
            asset.save()
        else:
            candidate = get_object_or_404(Observation.objects.select_related("dataset"), pk=pk, dataset__enabled=True)
            existing = Monitor.objects.filter(dataset=candidate.dataset, identity=candidate.identity).first()
            if existing and not asset:
                return redirect("asset_detail", existing.asset_id)
            if not asset:
                asset = Asset.objects.create(name=candidate.identity[:200], kind=candidate.dataset.kind)
            monitor, created = Monitor.objects.get_or_create(
                asset=asset, dataset=candidate.dataset, defaults={"identity": candidate.identity},
            )
            if not created and monitor.identity != candidate.identity:
                messages.error(request, "This asset already has a different identity for this dataset. Edit the existing monitor to change it.")
                return redirect("asset_detail", asset.pk)
    messages.success(request, "Asset linked to inventory.")
    return redirect("asset_detail", asset.pk)


def alert_rows(request):
    mode = request.GET.get("state", "open")
    rows = Alert.objects.select_related("monitor__asset", "monitor__dataset", "acknowledged_by")
    if mode == "resolved":
        rows = rows.filter(resolved_at__isnull=False)
    elif mode != "all":
        mode = "open"
        rows = rows.filter(resolved_at__isnull=True)
    return mode, rows


@login_required
def alerts(request):
    mode, rows = alert_rows(request)
    return render(request, "assetwatch/alerts.html", {"mode": mode, "page_obj": page(request, rows)})


@login_required
def alert_csv(request):
    _, rows = alert_rows(request)
    response = HttpResponse("\ufeff", content_type="text/csv; charset=utf-8",
                            headers={"Content-Disposition": 'attachment; filename="assetwatch-alerts.csv"'})
    writer = csv.writer(response)
    writer.writerow(["asset", "dataset", "identity", "reason", "opened_at", "last_seen_at_open", "acknowledged_at", "resolved_at"])
    for alert in rows.iterator():
        monitor = alert.monitor
        names = [monitor.asset.name, monitor.dataset.name, alert.identity]
        safe_names = ["'" + name if name.lstrip().startswith(("=", "+", "-", "@")) or name.startswith(("\r", "\t", "\n"))
                      else name for name in names]
        writer.writerow([*safe_names, alert.reason, alert.opened_at.isoformat(),
                         alert.last_seen_at_open.isoformat() if alert.last_seen_at_open else "",
                         alert.acknowledged_at.isoformat() if alert.acknowledged_at else "",
                         alert.resolved_at.isoformat() if alert.resolved_at else ""])
    return response


@role("write")
@require_POST
def acknowledge(request, pk):
    Alert.objects.filter(pk=pk, acknowledged_at=None, resolved_at=None).update(
        acknowledged_at=timezone.now(), acknowledged_by=request.user,
    )
    return redirect("alerts")


@role("admin")
def settings_view(request):
    saved = Connection.objects.filter(pk=1).first() or Connection(pk=1)
    if request.method == "POST":
        with transaction.atomic():
            saved = Connection.objects.filter(pk=1).first() or Connection(pk=1)
            form = ConnectionForm(request.POST, instance=saved)
            if form.is_valid():
                connection = form.save(commit=False)
                changes = set(form.changed_data)
                for service in ("elastic", "kibana"):
                    if form.cleaned_data[f"clear_{service}_key"]:
                        connection.credential(service, "")
                    elif form.cleaned_data[f"{service}_key"]:
                        connection.credential(service, form.cleaned_data[f"{service}_key"])
                connection.save()
                if "elastic_url" in changes:
                    Dataset.objects.update(query_revision=F("query_revision") + 1, last_success=None, sync_error="")
                    Monitor.objects.update(last_seen=None, checked_at=None, created_at=timezone.now())
                    Observation.objects.all().delete()
                    close_alerts(Monitor.objects.all(), "changed")
                if changes & {"kibana_url", "kibana_key", "clear_kibana_key", "ca_pem"}:
                    FleetAgent.objects.all().delete()
                    SyncState.objects.filter(pk=1).update(fleet_success=None, fleet_error="")
                messages.success(request, "Connection settings saved.")
                return redirect("settings")
    else:
        form = ConnectionForm(instance=saved)
    return form_page(request, form, "SIEM connection", "dashboard", "Settings",
                     {**sync_context(), "settings_page": True})


@role("admin")
@require_POST
def test_connection(request):
    connection = Connection.objects.filter(pk=1).first()
    if not connection or not connection.elastic_url:
        messages.error(request, "Save the Elasticsearch URL first.")
        return redirect("settings")
    try:
        with clients(connection) as (elastic, kibana):
            version = elastic.version()
            messages.success(request, f"Connected to Elasticsearch {version}.")
            if kibana:
                kibana.request("GET", "/api/fleet/agents", params={"page": 1, "perPage": 1})
                messages.success(request, "Fleet read access verified.")
    except ElasticError as exc:
        messages.error(request, str(exc))
    return redirect("settings")


@role("write")
@require_POST
def request_sync(request):
    if Connection.objects.filter(pk=1).exclude(elastic_url="").exists():
        SyncState.objects.update_or_create(pk=1, defaults={"requested_at": timezone.now()})
        messages.success(request, "Sync requested.")
    else:
        messages.error(request, "Configure the Elasticsearch connection first.")
    return redirect("dashboard")


@role("admin")
def accounts(request):
    return render(request, "assetwatch/accounts.html", {
        "page_obj": page(request, User.objects.order_by("username")),
    })


@role("admin")
def account_edit(request, pk=None):
    user = get_object_or_404(User, pk=pk) if pk else None
    if user and (user.is_superuser or user.pk == request.user.pk):
        raise PermissionDenied
    data = request.POST if request.method == "POST" else None
    form = AccountEditForm(data, instance=user) if user else AccountCreateForm(data)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, "User account saved.")
        return redirect("accounts")
    return form_page(request, form, "Edit account" if user else "New user", "accounts", "User management")


@role("admin")
def account_password(request, pk):
    user = get_object_or_404(User, pk=pk)
    if user.is_superuser or user.pk == request.user.pk:
        raise PermissionDenied
    form = AdminPasswordChangeForm(user, request.POST if request.method == "POST" else None)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, "Password changed.")
        return redirect("accounts")
    return form_page(request, form, "Set password", "accounts", user.username)


@login_required
def coverage(request):
    context = sync_context()
    query = request.GET.get("q", "").strip()
    rows = Monitor.objects.select_related("asset", "dataset").order_by(
        F("last_seen").desc(nulls_last=True), "asset__name", "dataset__name", "pk",
    )
    if query:
        rows = rows.filter(Q(asset__name__icontains=query) | Q(dataset__name__icontains=query) | Q(identity__icontains=query))
    result_page = page(request, rows)
    return render(request, "assetwatch/coverage.html", {
        **context, "q": query, "page_obj": result_page, "rows": coverage_rows(result_page, context),
    })


def coverage_rows(monitors, context):
    rows = []
    for monitor in monitors:
        status = row_status(monitor, context)
        rows.append((monitor, status, STATUS[status]))
    return rows
