from datetime import timedelta
from unittest.mock import Mock, patch

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from .elastic import Elastic, ElasticError, elastic_client
from .models import Alert, Asset, Connection, Dataset, Monitor, Observation, SyncState, User
from .monitoring import condition, run_sync, sync_dataset


class MonitoringTests(TestCase):
    def setUp(self):
        self.now = timezone.now()
        self.asset = Asset.objects.create(name="DC-01", kind="agent")
        self.dataset = Dataset.objects.create(name="Windows Security", kind="agent", threshold_minutes=15)
        self.monitor = Monitor.objects.create(
            asset=self.asset, dataset=self.dataset, identity="dc-01", created_at=self.now - timedelta(hours=2),
        )
        self.elastic = Mock()
        self.elastic.version.return_value = "9.0.0"
        self.elastic.log_sources.return_value = []

    def test_asset_can_have_silent_datasets_and_recover(self):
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
        with patch("assetwatch.monitoring.elastic_client") as clients:
            clients.return_value.__enter__.return_value = self.elastic
            run_sync(connection)
        self.monitor.refresh_from_db()
        self.assertEqual(self.monitor.checked_at, before)
        self.assertIsNone(self.monitor.last_seen)
        self.assertFalse(Observation.objects.exists())
        self.assertIsNone(Alert.objects.get().resolved_at)
        self.assertEqual(condition(self.monitor), "unknown")

    def test_failed_dataset_is_logged_and_new_manual_request_stays_queued(self):
        connection = Connection.objects.create(elastic_url="https://es.example")
        requested = self.now - timedelta(seconds=10)
        state = SyncState.objects.create(pk=1, requested_at=requested)
        new_request = self.now + timedelta(seconds=10)

        def fail(*args):
            SyncState.objects.filter(pk=1).update(requested_at=new_request)
            raise ElasticError("Service returned HTTP 403 (security_exception)")

        self.elastic.observations.side_effect = fail
        with patch("assetwatch.monitoring.elastic_client") as elastic_client, self.assertLogs("assetwatch.sync") as log:
            elastic_client.return_value.__enter__.return_value = self.elastic
            self.assertFalse(run_sync(connection, full_scan=True, requested_at=requested))
        self.assertIn("Checking dataset 1/1", "\n".join(log.output))
        self.assertIn("Windows Security: Service returned HTTP 403", "\n".join(log.output))
        state.refresh_from_db()
        self.assertEqual(state.requested_at, new_request)
        self.assertIn("HTTP 403", state.last_error)
        self.assertGreaterEqual(state.finished_at, state.started_at)
        self.elastic.observations.side_effect = None
        self.elastic.observations.return_value = []
        with patch("assetwatch.monitoring.elastic_client") as elastic_client:
            elastic_client.return_value.__enter__.return_value = self.elastic
            self.assertTrue(run_sync(connection, full_scan=True, requested_at=new_request))
        state.refresh_from_db()
        self.assertIsNone(state.requested_at)
        self.assertEqual(state.last_error, "")

    def test_sync_lock_blocks_a_second_worker_and_allows_restart(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        from django.core.files import locks
        from django.core.management import CommandError, call_command
        from django.test import override_settings

        Connection.objects.create(elastic_url="https://es.example")
        with TemporaryDirectory() as directory, override_settings(DATA_DIR=Path(directory)):
            with patch("assetwatch.management.commands.sync_logs.run_sync", return_value=True) as sync:
                with (Path(directory) / "worker.lock").open("a+b") as lock:
                    self.assertTrue(locks.lock(lock, locks.LOCK_EX | locks.LOCK_NB))
                    with self.assertRaisesRegex(CommandError, "already running"):
                        call_command("sync_logs", once=True)
                sync.assert_not_called()
                call_command("sync_logs", once=True)
                call_command("sync_logs", once=True)
                self.assertEqual(sync.call_count, 2)

    def test_sync_once_returns_error_to_the_terminal(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        from django.core.management import CommandError, call_command
        from django.test import override_settings

        Connection.objects.create(elastic_url="https://es.example")
        with TemporaryDirectory() as directory, override_settings(DATA_DIR=Path(directory)):
            with patch("assetwatch.management.commands.sync_logs.run_sync", return_value=False):
                with self.assertRaisesRegex(CommandError, "Sync reported errors"):
                    call_command("sync_logs", once=True)

    def test_manual_sync_rescans_history_and_imports_idempotently(self):
        dataset = Dataset.objects.create(name="Windows System", kind="agent", auto_import=True,
                                         last_success=self.now - timedelta(minutes=5))
        self.elastic.observations.return_value = [("dc-01", self.now), ("dc-02", self.now)]
        self.assertEqual(sync_dataset(self.elastic, dataset, full_scan=True), (2, 2))
        _, start, end, diagnostic = self.elastic.observations.call_args.args
        self.assertEqual(end - start, timedelta(hours=dataset.discovery_hours))
        self.assertTrue(diagnostic)
        self.assertEqual(dataset.monitors.get(identity="dc-01").asset_id, self.asset.pk)
        self.assertEqual(Asset.objects.count(), 2)
        dataset.refresh_from_db()
        self.assertEqual(sync_dataset(self.elastic, dataset), (2, 0))
        _, start, end, diagnostic = self.elastic.observations.call_args.args
        self.assertLess(end - start, timedelta(minutes=11))
        self.assertFalse(diagnostic)
        self.assertEqual(Asset.objects.count(), 2)

    def test_syslog_missing_host_reports_fields_for_the_selected_dataset(self):
        client = Elastic("https://elastic.example", "")
        self.dataset.filter_field = "data_stream.dataset"
        self.dataset.filter_value = "cisco_ios.log"
        with patch.object(client, "request", side_effect=[
            ({"id": "p1"}, {}),
            ({"aggregations": {"assets": {"buckets": []}}}, {}),
            ({"hits": {"total": {"value": 1}}, "aggregations": {
                "with_timestamp": {"doc_count": 30},
                "in_window": {"doc_count": 25, "sender_fields": {"buckets": {
                    "log.syslog.hostname": {"doc_count": 24}, "observer.name": {"doc_count": 0},
                }}},
            }}, {}),
            ({}, {}),
        ]) as request:
            with self.assertRaises(ElasticError) as error:
                list(client.observations(self.dataset, self.now - timedelta(hours=1), self.now, True))
        self.assertIn("log.syslog.hostname (24)", str(error.exception))
        self.assertNotIn("observer.name", str(error.exception))
        probe = request.call_args_list[2].kwargs["json"]
        self.assertEqual(probe["query"], {"term": {"data_stream.dataset": "cisco_ios.log"}})
        self.assertIn("range", probe["aggs"]["in_window"]["filter"])

    def test_empty_full_scan_reports_missing_timestamp_and_closes_current_pit(self):
        client = Elastic("https://elastic.example", "")
        with patch.object(client, "request", side_effect=[
            ({"id": "p1"}, {}),
            ({"pit_id": "p2", "aggregations": {"assets": {"buckets": []}}}, {}),
            ({"pit_id": "p3", "hits": {"total": {"value": 1}}, "aggregations": {
                "with_timestamp": {"doc_count": 0}, "in_window": {"doc_count": 0},
            }}, {}),
            ({}, {}),
        ]) as request:
            with self.assertRaisesRegex(ElasticError, "no value for timestamp field"):
                list(client.observations(self.dataset, self.now - timedelta(hours=1), self.now, True))
        self.assertEqual(request.call_args.kwargs["json"], {"id": "p3"})

    def test_elasticsearch_certificate_verification_settings(self):
        connection = Connection(elastic_url="https://elastic.example")
        with elastic_client(connection) as client:
            self.assertIs(client.session.verify, True)
        connection.ca_pem = "test CA material"
        with elastic_client(connection) as client:
            from pathlib import Path
            ca_file = Path(client.session.verify)
            self.assertEqual(ca_file.read_text(), connection.ca_pem)
        self.assertFalse(ca_file.exists())
        connection.skip_tls_verification = True
        with elastic_client(connection) as client:
            self.assertIs(client.session.verify, False)

    def test_discovery_lists_sources_without_backing_indices(self):
        client = Elastic("https://elastic.example", "")
        with patch.object(client, "request", return_value=({
            "data_streams": [{"name": "logs-system.security-default"}],
            "aliases": [{"name": "security-live"}],
            "indices": [{"name": "legacy-events"}, {"name": ".ds-private"},
                        {"name": "backing-index", "data_stream": "logs-system.security-default"}],
        }, {})):
            self.assertEqual(client.log_sources(), [
                ("legacy-events", "Index"), ("logs-system.security-default", "Data stream"),
                ("security-live", "Alias"),
            ])

    def test_composite_continues_with_rotating_pit_and_closes_it(self):
        client = Elastic("https://elastic.example", "")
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
        client = Elastic("https://elastic.example", "")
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

    def test_dashboard_explains_queued_sync_without_worker(self):
        self.client.force_login(self.writer)
        Connection.objects.create(elastic_url="https://es.example")
        with self.assertLogs("assetwatch.sync", level="INFO") as log:
            response = self.client.post(reverse("request_sync"), follow=True)
        self.assertIn("Manual sync requested.", "\n".join(log.output))
        self.assertContains(response, "Waiting for the sync worker")
        self.assertIsNotNone(SyncState.objects.get(pk=1).requested_at)

    def test_tls_setting_is_saved_and_used_by_connection_test(self):
        self.client.force_login(self.admin)
        self.assertRedirects(self.client.post(reverse("settings"), {
            "elastic_url": "https://es.example:9200", "interval_minutes": 5, "skip_tls_verification": "on",
        }), reverse("settings"))
        self.assertTrue(Connection.objects.get(pk=1).skip_tls_verification)
        with patch.object(Elastic, "version", autospec=True, return_value="9.0.0") as version:
            response = self.client.post(reverse("test_connection"), follow=True)
        self.assertIs(version.call_args.args[0].session.verify, False)
        self.assertContains(response, "Connected to Elasticsearch 9.0.0.")
        self.assertNotContains(response, "Kibana")
        self.assertNotContains(self.client.get(reverse("asset_detail", args=[self.asset.pk])), "Fleet")
        self.assertContains(self.client.get(reverse("login")), 'data-theme="light"')

    def test_select_discovered_dataset_without_typing_index_or_filter(self):
        from html import unescape
        from urllib.parse import parse_qs, urlsplit

        connection = Connection.objects.create(elastic_url="https://es.example")
        client = Mock()
        source = "logs-system-default"
        client.log_sources.return_value = [(source, "Data stream")]
        client.source_fields.return_value = (["@timestamp"], ["host.name"], ["event.dataset"])
        client.dataset_values.return_value = [("event.dataset", "system.security")]
        catalog = reverse("dataset_catalog")
        self.client.force_login(self.reader)
        self.assertEqual(self.client.get(catalog).status_code, 403)
        self.client.force_login(self.writer)
        with patch("assetwatch.views.elastic_client") as elastic_client:
            elastic_client.return_value.__enter__.return_value = client
            self.assertContains(self.client.get(catalog), source)
            results = self.client.get(catalog, {"source": source})
        elastic_client.assert_called_with(connection)
        self.assertContains(results, "system.security")
        options = results.context["options"]
        self.assertEqual(len(options), 2)
        selected = self.client.get(unescape(options[1]["url"]))
        form = selected.context["form"]
        self.assertEqual(form["index_pattern"].value(), source)
        self.assertEqual(form["filter_field"].value(), "event.dataset")
        self.assertEqual(form["filter_value"].value(), "system.security")
        self.assertEqual(form["identity_field"].value(), "host.name")
        self.assertEqual(parse_qs(urlsplit(options[0]["url"]).query)["source"], [source])
        data = {field.name: field.value() for field in form.visible_fields()}
        self.assertRedirects(self.client.post(reverse("dataset_new"), data), reverse("datasets"))
        self.assertTrue(Dataset.objects.filter(index_pattern=source, filter_value="system.security").exists())

    def test_form_fields_have_inline_help(self):
        from .forms import (
            AccountCreateForm, AccountEditForm, AssetForm, ConnectionForm, DatasetForm, MonitorForm,
            SetAccountPasswordForm, SignInForm, UserPasswordForm,
        )
        forms = (
            AccountCreateForm(), AccountEditForm(instance=self.writer), AssetForm(), ConnectionForm(),
            DatasetForm(), MonitorForm(asset=self.asset), SetAccountPasswordForm(self.writer),
            SignInForm(), UserPasswordForm(self.writer),
        )
        for form in forms:
            for field in form.visible_fields():
                with self.subTest(form=type(form).__name__, field=field.name):
                    self.assertTrue(field.help_text)

    def test_syslog_import_and_configuration(self):
        self.client.force_login(self.admin)
        result = self.client.post(reverse("settings"), {
            "elastic_url": "https://es.example:9200", "elastic_key": "test-key", "interval_minutes": 5, "enabled": "on",
        })
        self.assertEqual(result.status_code, 302)
        connection = Connection.objects.get()
        self.assertNotEqual(connection.elastic_secret, "test-key")
        self.assertEqual(connection.credential(), "test-key")
        self.assertEqual(self.client.post(reverse("request_sync")).status_code, 302)
        self.assertIsNotNone(SyncState.objects.get().requested_at)
        found = Observation.objects.create(dataset=self.dataset, identity="192.0.2.1", last_seen=timezone.now())
        self.assertEqual(self.client.get(reverse("discovery")).status_code, 200)
        address = reverse("import_discovery", args=[found.pk])
        for _ in range(2):
            self.assertRedirects(self.client.post(address, {"asset": self.asset.pk}), reverse("asset_detail", args=[self.asset.pk]))
        self.assertEqual(Monitor.objects.get().identity, "192.0.2.1")

class BootstrapTests(TestCase):
    def test_empty_inventory_bootstraps_and_imports(self):
        client = Mock()
        client.version.return_value = '9.6.0'
        client.log_sources.return_value = [('logs-test-default', 'Data stream')]
        client.source_fields.return_value = (['@timestamp'], ['host.name'], [])
        client.observations.return_value = [('device-1', timezone.now())]
        connection = Connection.objects.create(elastic_url='https://es.example')
        with patch('assetwatch.monitoring.elastic_client') as factory:
            factory.return_value.__enter__.return_value = client
            self.assertTrue(run_sync(connection))
            self.assertTrue(run_sync(connection))
        self.assertEqual(Dataset.objects.count(), 1)
        self.assertEqual(Monitor.objects.count(), 1)

    def test_disabled_inventory_is_not_reenabled(self):
        Dataset.objects.create(name='disabled', kind='other', enabled=False)
        connection = Connection.objects.create(elastic_url='https://es.example')
        with patch('assetwatch.monitoring.elastic_client') as factory:
            client = factory.return_value.__enter__.return_value
            self.assertFalse(run_sync(connection))
            client.log_sources.assert_not_called()
        self.assertFalse(Dataset.objects.get().enabled)

    def test_sender_metadata_and_cross_dataset_deduplication(self):
        client = Mock()
        client.observations.return_value = [('server01', timezone.now())]
        client.sender_details = {'server01': {'host': {'name': 'server01', 'ip': ['10.0.0.10']}}}
        first = Dataset.objects.create(name='first', kind='other', auto_import=True)
        second = Dataset.objects.create(name='second', kind='other', auto_import=True)
        sync_dataset(client, first)
        sync_dataset(client, second)
        self.assertEqual(Asset.objects.count(), 1)
        self.assertEqual(Asset.objects.get().address, '10.0.0.10')
        self.assertEqual(Monitor.objects.count(), 2)
