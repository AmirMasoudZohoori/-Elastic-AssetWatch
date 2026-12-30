from datetime import timedelta
from unittest.mock import Mock, patch

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from .elastic import Elastic, ElasticError
from .models import Alert, Asset, Connection, Dataset, FleetAgent, Monitor, Observation, SyncState, User
from .monitoring import condition, run_sync, sync_dataset


class MonitoringTests(TestCase):
    def setUp(self):
        self.now = timezone.now()
        self.asset = Asset.objects.create(name="DC-01", kind="agent", fleet_id="agent-1")
        self.dataset = Dataset.objects.create(name="Windows Security", kind="agent", threshold_minutes=15)
        self.monitor = Monitor.objects.create(
            asset=self.asset, dataset=self.dataset, identity="dc-01", created_at=self.now - timedelta(hours=2),
        )
        self.elastic = Mock()
        self.elastic.version.return_value = "9.0.0"

    def test_healthy_agent_can_have_silent_datasets_and_recover(self):
        FleetAgent.objects.create(agent_id="agent-1", hostname="DC-01", status="online", observed_at=self.now)
        fresh = self.now - timedelta(minutes=1)
        old = self.now - timedelta(hours=1)
        second = Dataset.objects.create(name="Sysmon", kind="agent", threshold_minutes=15)
        Monitor.objects.create(asset=self.asset, dataset=second, identity="dc-01")
        self.elastic.observations.return_value = [("dc-01", old)]
        sync_dataset(self.elastic, self.dataset)
        sync_dataset(self.elastic, self.dataset)
        self.elastic.observations.return_value = [("dc-01", fresh)]
        sync_dataset(self.elastic, second)
        self.assertEqual(Alert.objects.get().reason, "silent")
        self.assertEqual(Alert.objects.get().last_seen_at_open, old)
        sync_dataset(self.elastic, self.dataset)
        alert = Alert.objects.get()
        self.assertEqual(alert.resolution, "resumed")
        self.monitor.refresh_from_db()
        self.assertEqual(condition(self.monitor), "active")
        self.assertEqual(self.monitor.last_seen, fresh)

    def test_absence_alert_and_partial_search_preserve_state(self):
        self.elastic.observations.return_value = []
        sync_dataset(self.elastic, self.dataset)
        self.assertEqual(Alert.objects.get().reason, "never")
        self.monitor.refresh_from_db()
        before = self.monitor.checked_at

        def partial(*args):
            yield "dc-01", self.now
            raise ElasticError("partial")

        self.elastic.observations.side_effect = partial
        connection = Connection.objects.create(elastic_url="https://elastic.example")
        with patch("assetwatch.monitoring.clients") as clients:
            clients.return_value.__enter__.return_value = (self.elastic, None)
            run_sync(connection)
        self.monitor.refresh_from_db()
        self.assertEqual(self.monitor.checked_at, before)
        self.assertIsNone(self.monitor.last_seen)
        self.assertFalse(Observation.objects.exists())
        self.assertIsNone(Alert.objects.get().resolved_at)
        self.assertEqual(condition(self.monitor), "unknown")

    def test_fleet_updates_independently_when_log_access_fails(self):
        self.elastic.version.side_effect = ElasticError("unreachable")
        kibana = Elastic("https://kibana.example/s/soc", "", None)
        first = {"id": "agent-1", "status": "online", "last_checkin": self.now.isoformat(),
                 "local_metadata": {"host": {"hostname": "DC-01"}}}
        second = {"id": "agent-2", "status": "offline", "local_metadata": {}}
        connection = Connection.objects.create(elastic_url="https://elastic.example",
                                               kibana_url="https://kibana.example/s/soc")
        with patch.object(kibana, "request", side_effect=[
            ({"items": [first], "total": 2}, {}), ({"items": [second], "total": 2}, {}),
        ]) as fleet_request, patch("assetwatch.monitoring.clients") as clients:
            clients.return_value.__enter__.return_value = (self.elastic, kibana)
            run_sync(connection)
        self.assertEqual(fleet_request.call_args.kwargs["params"]["page"], 2)
        self.assertEqual(FleetAgent.objects.get(agent_id="agent-1").hostname, "DC-01")
        self.assertIsNotNone(SyncState.objects.get().fleet_success)
        self.dataset.refresh_from_db()
        self.assertEqual(self.dataset.sync_error, "unreachable")
        self.assertFalse(Alert.objects.exists())

    def test_composite_continues_with_rotating_pit_and_closes_it(self):
        client = Elastic("https://elastic.example", "", None)
        response = Mock(side_effect=[
            ({"id": "p1"}, {}),
            ({"pit_id": "p2", "aggregations": {"assets": {"after_key": {"identity": "a"}, "buckets": [
                {"key": {"identity": "a"}, "last": {"value": 1700000000000}},
            ]}}}, {}),
            ({"pit_id": "p3", "aggregations": {"assets": {"buckets": [
                {"key": {"identity": "b"}, "last": {"value": 1700001000000}},
            ]}}}, {}),
            ({}, {}),
        ])

        calls = []

        def request(*args, **kwargs):
            from copy import deepcopy
            calls.append(deepcopy(kwargs))
            return response(*args, **kwargs)

        with patch.object(client, "request", side_effect=request):
            result = dict(client.observations(self.dataset, self.now - timedelta(days=1), self.now))
        self.assertEqual(list(result), ["a", "b"])
        self.assertEqual(calls[2]["json"]["pit"]["id"], "p2")
        self.assertEqual(calls[2]["json"]["aggs"]["assets"]["composite"]["after"], {"identity": "a"})
        self.assertEqual(calls[3]["json"], {"id": "p3"})

    def test_missing_index_and_permission_failure_are_distinct(self):
        client = Elastic("https://elastic.example", "", None)
        with patch.object(client, "request", side_effect=ElasticError("missing", "index_not_found_exception")):
            self.assertEqual(list(client.observations(self.dataset, self.now, self.now)), [])
        with patch.object(client, "request", side_effect=ElasticError("forbidden", "security_exception")):
            with self.assertRaises(ElasticError):
                list(client.observations(self.dataset, self.now, self.now))


class WebTests(TestCase):
    def setUp(self):
        self.reader = User.objects.create_user(username="reader", password="random-reader-1234")
        self.writer = User.objects.create_user(username="writer", password="random-writer-1234", role="write")
        self.admin = User.objects.create_user(username="manager", password="random-manager-1234", role="admin")
        self.asset = Asset.objects.create(name="Firewall", kind="syslog")
        self.dataset = Dataset.objects.create(name="Firewall Syslog", kind="syslog", identity_field="source.ip")

    def test_navigation_and_server_side_permissions(self):
        self.assertEqual(self.client.get(reverse("assets")).status_code, 302)
        self.client.force_login(self.reader)
        for route in ("dashboard", "assets", "datasets", "coverage", "discovery", "alerts", "alert_csv"):
            self.assertEqual(self.client.get(reverse(route)).status_code, 200, route)
        for route in ("settings", "asset_new", "accounts", "dataset_new", "request_sync"):
            self.assertEqual(self.client.post(reverse(route)).status_code, 403, route)
        self.client.force_login(self.writer)
        self.assertEqual(self.client.get(reverse("settings")).status_code, 403)
        self.assertEqual(self.client.get(reverse("monitor_new", args=[self.asset.pk])).status_code, 200)
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get(reverse("accounts")).status_code, 200)
        self.assertEqual(self.client.get(reverse("settings")).status_code, 200)

    def test_syslog_import_and_configuration(self):
        self.client.force_login(self.admin)
        result = self.client.post(reverse("settings"), {
            "elastic_url": "https://es.example:9200", "elastic_key": "test-key", "interval_minutes": 5, "enabled": "on",
        })
        self.assertEqual(result.status_code, 302)
        connection = Connection.objects.get()
        self.assertNotEqual(connection.elastic_secret, "test-key")
        self.assertEqual(connection.credential("elastic"), "test-key")
        self.assertEqual(self.client.post(reverse("request_sync")).status_code, 302)
        self.assertIsNotNone(SyncState.objects.get().requested_at)
        found = Observation.objects.create(dataset=self.dataset, identity="192.0.2.1", last_seen=timezone.now())
        self.assertEqual(self.client.get(reverse("discovery")).status_code, 200)
        address = reverse("import_discovery", args=["logs", found.pk])
        for _ in range(2):
            self.assertRedirects(self.client.post(address, {"asset": self.asset.pk}), reverse("asset_detail", args=[self.asset.pk]))
        self.assertEqual(Monitor.objects.get().identity, "192.0.2.1")
