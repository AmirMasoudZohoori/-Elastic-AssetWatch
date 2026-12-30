import re
import ssl
from urllib.parse import urlsplit

from cryptography import x509
from django import forms
from django.contrib.auth.forms import (
    AdminPasswordChangeForm, AuthenticationForm, PasswordChangeForm, UserChangeForm, UserCreationForm, UsernameField,
)

from .models import Asset, Connection, Dataset, Monitor, User


class ConnectionForm(forms.ModelForm):
    elastic_key = forms.CharField(label="Elasticsearch API key", required=False, widget=forms.PasswordInput,
                                  help_text="Enter the encoded value. Leave it blank to keep the current key.")
    clear_elastic_key = forms.BooleanField(label="Clear Elasticsearch API key", required=False,
                                           help_text="Remove the stored key when you save these settings.")
    interval_minutes = forms.IntegerField(label="Sync interval (minutes)", min_value=1, max_value=1440,
                                         help_text="Minutes between automatic checks when scheduled sync is enabled.")

    class Meta:
        model = Connection
        fields = ["elastic_url", "elastic_key", "clear_elastic_key", "ca_pem",
                  "skip_tls_verification", "interval_minutes", "enabled"]
        labels = {"elastic_url": "Elasticsearch URL", "ca_pem": "Private CA certificate (PEM)",
                  "skip_tls_verification": "Skip TLS certificate verification", "enabled": "Scheduled sync"}
        help_texts = {
            "elastic_url": "Enter the base Elasticsearch URL, such as https://es.example.org:9200.",
            "ca_pem": "Paste the PEM certificate chain if Elasticsearch uses a private certificate authority.",
            "skip_tls_verification": "Use only for testing. This skips certificate and hostname checks.",
            "enabled": "Run checks automatically. The sync worker must be running for both scheduled and manual checks.",
        }
        widgets = {"ca_pem": forms.Textarea(attrs={"rows": 3})}

    def clean(self):
        data = super().clean()
        url = data.get("elastic_url")
        if url:
            parsed = urlsplit(url)
            if parsed.scheme not in ("http", "https") or parsed.username or parsed.password or parsed.query or parsed.fragment:
                self.add_error("elastic_url", "Enter an HTTP(S) URL without credentials, a query string, or a fragment.")
        key = data.get("elastic_key")
        if key and (not re.fullmatch(r"[a-zA-Z0-9_+/=-]{1,2048}", key) or data.get("clear_elastic_key")):
            self.add_error("elastic_key", "Enter a valid encoded API key and uncheck the clear option.")
        if data.get("enabled") and not data.get("elastic_url"):
            self.add_error("elastic_url", "An Elasticsearch URL is required for syncing.")
        return data

    def clean_ca_pem(self):
        value = self.cleaned_data["ca_pem"]
        if value:
            try:
                x509.load_pem_x509_certificates(value.encode())
                ssl.create_default_context(cadata=value)
            except (ValueError, ssl.SSLError) as exc:
                raise forms.ValidationError("Enter a valid PEM CA certificate.") from exc
        return value


class DatasetForm(forms.ModelForm):
    threshold_minutes = forms.IntegerField(label="Inactivity threshold (minutes)", min_value=1, max_value=525600,
                                           initial=Dataset._meta.get_field("threshold_minutes").get_default(),
                                           help_text="Default time without a log before an alert opens for a monitored sender.")
    discovery_hours = forms.IntegerField(label="Discovery lookback (hours)", min_value=1, max_value=8760,
                                         initial=Dataset._meta.get_field("discovery_hours").get_default(),
                                         help_text="Hours of log history to scan on the first or a manually requested sync.")

    class Meta:
        model = Dataset
        fields = ["name", "kind", "index_pattern", "identity_field", "time_field", "filter_field",
                  "filter_value", "threshold_minutes", "discovery_hours", "auto_import", "enabled"]
        labels = {"name": "Dataset name", "kind": "Collection type", "index_pattern": "Index or data stream pattern",
                  "identity_field": "Sender identity field", "time_field": "Timestamp field",
                  "filter_field": "Dataset filter field", "filter_value": "Exact filter value",
                  "auto_import": "Automatically import senders", "enabled": "Monitoring enabled"}
        help_texts = {
            "name": "Use a unique display name for this log source, such as Windows Security.",
            "kind": "Choose how these logs are collected. This also labels any assets created by sync.",
            "index_pattern": "Enter an Elasticsearch index, alias, data stream, or wildcard such as logs-windows.*.",
            "identity_field": "Use a stable keyword or IP field for the device. For Syslog, check log.syslog.hostname. A relay address may group multiple devices.",
            "time_field": "Use @timestamp for event time, or event.ingested if your pipeline records arrival time.",
            "filter_field": "Optional exact-match field, such as data_stream.dataset.",
            "filter_value": "Enter the exact indexed value, such as system.security. Leave both filter fields blank to scan the entire pattern.",
            "auto_import": "Create monitored feeds from discovered senders. With this off, review them under Discovery and import manually.",
            "enabled": "Include this dataset in manual and scheduled syncs.",
        }

    def clean_index_pattern(self):
        pattern = self.cleaned_data["index_pattern"]
        if not re.fullmatch(r"[\w.*-]+(,[\w.*-]+)*", pattern):
            raise forms.ValidationError("Enter one index pattern or several patterns separated by commas.")
        return pattern

    def clean(self):
        data = super().clean()
        for field in ("identity_field", "time_field", "filter_field"):
            if data.get(field) and not re.fullmatch(r"[a-zA-Z0-9_@.-]+", data[field]):
                self.add_error(field, "Enter a valid Elasticsearch field name.")
        if bool(data.get("filter_field")) != bool(data.get("filter_value")):
            self.add_error("filter_value", "Fill in both filter fields or leave both blank.")
        return data


class AssetForm(forms.ModelForm):
    class Meta:
        model = Asset
        fields = ["name", "kind", "address", "location", "owner", "notes", "active"]
        labels = {"name": "Asset name", "kind": "Collection type", "address": "Address or IP",
                  "location": "Location", "owner": "Technical owner",
                  "notes": "Notes", "active": "Asset enabled"}
        help_texts = {
            "name": "Enter the display name for the asset, such as DC-01.",
            "kind": "Choose the asset's main collection method.",
            "address": "Optional inventory address. Each monitor has its own Elasticsearch sender identity.",
            "location": "Optional site, region, or other location.",
            "owner": "Optional person or team responsible for the asset.",
            "notes": "Optional operational details for the team.",
            "active": "Include the asset's enabled monitors in sync and alert evaluation.",
        }
        widgets = {"notes": forms.Textarea(attrs={"rows": 4})}


class MonitorForm(forms.ModelForm):
    threshold_minutes = forms.IntegerField(label="Custom threshold (minutes)", min_value=1, max_value=525600,
                                           required=False, help_text="Leave this blank to use the dataset's default threshold.")

    class Meta:
        model = Monitor
        fields = ["dataset", "identity", "threshold_minutes", "enabled"]
        labels = {"dataset": "Dataset", "identity": "Exact identity value in Elastic", "enabled": "Monitoring enabled"}
        help_texts = {
            "dataset": "Choose the existing dataset to monitor for this asset.",
            "identity": "Enter the value recorded in that dataset's sender identity field, such as dc-01 or an IP address.",
            "enabled": "Check delivery and evaluate alerts for this asset and dataset.",
        }


    def __init__(self, *args, asset, **kwargs):
        super().__init__(*args, **kwargs)
        self.asset = asset
        if self.instance.pk:
            self.fields["dataset"].disabled = True

    def clean_dataset(self):
        dataset = self.cleaned_data["dataset"]
        if Monitor.objects.filter(asset=self.asset, dataset=dataset).exclude(pk=self.instance.pk).exists():
            raise forms.ValidationError("This dataset is already linked to the asset.")
        return dataset


ACCOUNT_HELP = {
    "email": "Optional contact address for this account.",
    "role": "Read can view, write can manage monitoring, and admin can also manage settings and accounts.",
}


class AccountCreateForm(UserCreationForm):
    class Meta:
        model = User
        fields = ["username", "email", "role"]
        help_texts = ACCOUNT_HELP


class AccountEditForm(UserChangeForm):
    password = None

    class Meta:
        model = User
        fields = ["email", "role", "is_active"]
        help_texts = {**ACCOUNT_HELP, "is_active": "Allow this user to sign in and use their assigned permissions."}


class SignInForm(AuthenticationForm):
    username = UsernameField(
        widget=forms.TextInput(attrs={"autofocus": True}),
        help_text="Enter the username assigned to your AssetWatch account.",
    )
    password = forms.CharField(
        strip=False, widget=forms.PasswordInput(attrs={"autocomplete": "current-password"}),
        help_text="Enter your AssetWatch password.",
    )


class UserPasswordForm(PasswordChangeForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["old_password"].help_text = "Enter the password you currently use to sign in."
        self.fields["new_password2"].help_text = "Enter the new password again to confirm it."


class SetAccountPasswordForm(AdminPasswordChangeForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["password2"].help_text = "Enter the new password again to confirm it."
