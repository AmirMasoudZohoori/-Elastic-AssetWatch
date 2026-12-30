import base64
import hashlib

from cryptography.fernet import Fernet
from django.conf import settings
from django.contrib.auth.models import AbstractUser
from django.db import models
from django.utils import timezone


class User(AbstractUser):
    class Role(models.TextChoices):
        ADMIN = "admin", "Administrator"
        WRITE = "write", "Editor"
        READ = "read", "Viewer"

    role = models.CharField(max_length=5, choices=Role.choices, default=Role.READ)

    @property
    def can_admin(self):
        return self.is_superuser or self.role == self.Role.ADMIN

    @property
    def can_write(self):
        return self.can_admin or self.role == self.Role.WRITE


class Connection(models.Model):
    elastic_url = models.URLField(max_length=500, blank=True)
    kibana_url = models.URLField(max_length=500, blank=True)
    elastic_secret = models.TextField(blank=True, editable=False)
    kibana_secret = models.TextField(blank=True, editable=False)
    ca_pem = models.TextField(blank=True)
    interval_minutes = models.PositiveIntegerField(default=5)
    enabled = models.BooleanField(default=False)

    def credential(self, service, value=None):
        field = f"{service}_secret"
        key = base64.urlsafe_b64encode(hashlib.sha256(
            ("assetwatch-credentials:" + settings.SECRET_KEY).encode()
        ).digest())
        cipher = Fernet(key)
        if value is not None:
            setattr(self, field, cipher.encrypt(value.encode()).decode() if value else "")
            return
        stored = getattr(self, field)
        return cipher.decrypt(stored.encode()).decode() if stored else ""


class Asset(models.Model):
    class Kind(models.TextChoices):
        AGENT = "agent", "Agent"
        SYSLOG = "syslog", "Syslog"
        OTHER = "other", "Other"

    name = models.CharField(max_length=200)
    kind = models.CharField(max_length=6, choices=Kind.choices)
    address = models.CharField(max_length=250, blank=True)
    owner = models.CharField(max_length=200, blank=True)
    location = models.CharField(max_length=200, blank=True)
    notes = models.TextField(blank=True)
    fleet_id = models.CharField(max_length=255, null=True, blank=True, unique=True)
    active = models.BooleanField(default=True)

    class Meta:
        ordering = ["name", "pk"]

    def __str__(self):
        return self.name


class Dataset(models.Model):
    name = models.CharField(max_length=150, unique=True)
    kind = models.CharField(max_length=6, choices=Asset.Kind.choices)
    index_pattern = models.CharField(max_length=250, default="logs-*")
    identity_field = models.CharField(max_length=150, default="host.name")
    time_field = models.CharField(max_length=150, default="event.ingested")
    filter_field = models.CharField(max_length=150, blank=True, default="data_stream.dataset")
    filter_value = models.CharField(max_length=250, blank=True)
    threshold_minutes = models.PositiveIntegerField(default=60)
    discovery_hours = models.PositiveIntegerField(default=168)
    enabled = models.BooleanField(default=True)
    last_success = models.DateTimeField(null=True, editable=False)
    sync_error = models.TextField(blank=True, editable=False)
    query_revision = models.PositiveIntegerField(default=0, editable=False)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class Observation(models.Model):
    dataset = models.ForeignKey(Dataset, on_delete=models.CASCADE)
    identity = models.CharField(max_length=255)
    last_seen = models.DateTimeField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["dataset", "identity"], name="observation_key")]


class FleetAgent(models.Model):
    agent_id = models.CharField(max_length=255, unique=True)
    hostname = models.CharField(max_length=200)
    status = models.CharField(max_length=40)
    last_checkin = models.DateTimeField(null=True)
    observed_at = models.DateTimeField()


class Monitor(models.Model):
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name="monitors")
    dataset = models.ForeignKey(Dataset, on_delete=models.PROTECT, related_name="monitors")
    identity = models.CharField(max_length=255)
    threshold_minutes = models.PositiveIntegerField(null=True, blank=True)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(null=True, editable=False)
    checked_at = models.DateTimeField(null=True, editable=False)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["asset", "dataset"], name="asset_dataset_key")]


class Alert(models.Model):
    monitor = models.ForeignKey(Monitor, on_delete=models.CASCADE, related_name="alerts")
    opened_at = models.DateTimeField(default=timezone.now)
    identity = models.CharField(max_length=255)
    last_seen_at_open = models.DateTimeField(null=True)
    resolved_at = models.DateTimeField(null=True)
    reason = models.CharField(max_length=12, choices=[("silent", "Log delivery stopped"), ("never", "No logs received")])
    resolution = models.CharField(max_length=15, blank=True, choices=[
        ("resumed", "Log delivery resumed"), ("paused", "Monitoring paused"), ("changed", "Configuration changed"),
    ])
    acknowledged_at = models.DateTimeField(null=True)
    acknowledged_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL)

    class Meta:
        ordering = ["-opened_at"]
        constraints = [models.UniqueConstraint(
            fields=["monitor"], condition=models.Q(resolved_at__isnull=True), name="one_open_alert",
        )]


class SyncState(models.Model):
    requested_at = models.DateTimeField(null=True)
    started_at = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    fleet_success = models.DateTimeField(null=True)
    fleet_error = models.TextField(blank=True)
    summary = models.TextField(blank=True)
