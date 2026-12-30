import re
import ssl

from cryptography import x509
from django import forms
from django.contrib.auth.forms import UserChangeForm, UserCreationForm

from .models import Asset, Connection, Dataset, Monitor, User


class ConnectionForm(forms.ModelForm):
    elastic_key = forms.CharField(label="Elasticsearch API key", required=False, widget=forms.PasswordInput,
                                  help_text="Enter the encoded value. Leave it blank to keep the current key.")
    kibana_key = forms.CharField(label="Kibana API key", required=False, widget=forms.PasswordInput)
    clear_elastic_key = forms.BooleanField(label="Clear Elasticsearch API key", required=False)
    clear_kibana_key = forms.BooleanField(label="Clear Kibana API key", required=False)
    interval_minutes = forms.IntegerField(label="Sync interval (minutes)", min_value=1, max_value=1440)

    class Meta:
        model = Connection
        fields = ["elastic_url", "elastic_key", "clear_elastic_key", "kibana_url", "kibana_key",
                  "clear_kibana_key", "ca_pem", "interval_minutes", "enabled"]
        labels = {"elastic_url": "Elasticsearch URL", "kibana_url": "Kibana or space URL",
                  "ca_pem": "Private CA certificate (PEM)", "enabled": "Scheduled sync"}
        widgets = {"ca_pem": forms.Textarea(attrs={"rows": 3})}

    def clean(self):
        data = super().clean()
        for service in ("elastic", "kibana"):
            url = data.get(f"{service}_url")
            if url:
                from urllib.parse import urlsplit
                parsed = urlsplit(url)
                if parsed.scheme not in ("http", "https") or parsed.username or parsed.password or parsed.query or parsed.fragment:
                    self.add_error(f"{service}_url", "Enter an HTTP(S) URL without credentials, a query string, or a fragment.")
            key = data.get(f"{service}_key")
            if key and (not re.fullmatch(r"[a-zA-Z0-9_+/=-]{1,2048}", key) or data.get(f"clear_{service}_key")):
                self.add_error(f"{service}_key", "Enter a valid encoded API key and uncheck the clear option.")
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
    threshold_minutes = forms.IntegerField(label="Inactivity threshold (minutes)", min_value=1, max_value=525600)
    discovery_hours = forms.IntegerField(label="Discovery lookback (hours)", min_value=1, max_value=8760)

    class Meta:
        model = Dataset
        fields = ["name", "kind", "index_pattern", "identity_field", "time_field", "filter_field",
                  "filter_value", "threshold_minutes", "discovery_hours", "enabled"]
        labels = {"name": "Dataset name", "kind": "Collection type", "index_pattern": "Index or data stream pattern",
                  "identity_field": "Sender identity field", "time_field": "Timestamp field",
                  "filter_field": "Dataset filter field", "filter_value": "Exact filter value", "enabled": "Monitoring enabled"}
        help_texts = {"identity_field": "For Syslog, use a field that identifies the original sender, such as source.ip.",
                      "time_field": "Use event.ingested to measure when Elastic received the event.",
                      "filter_value": "Leave both filter fields blank if the index pattern uniquely identifies the dataset."}

    def clean_index_pattern(self):
        pattern = self.cleaned_data["index_pattern"]
        if not re.fullmatch(r"[a-zA-Z0-9_.*-]+(,[a-zA-Z0-9_.*-]+)*", pattern):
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
        fields = ["name", "kind", "address", "location", "owner", "fleet_id", "notes", "active"]
        labels = {"name": "Asset name", "kind": "Collection type", "address": "Address or IP",
                  "location": "Location", "owner": "Technical owner", "fleet_id": "Fleet agent ID",
                  "notes": "Notes", "active": "Asset enabled"}
        widgets = {"notes": forms.Textarea(attrs={"rows": 4})}

    def clean_fleet_id(self):
        return self.cleaned_data["fleet_id"] or None


class MonitorForm(forms.ModelForm):
    threshold_minutes = forms.IntegerField(label="Custom threshold (minutes)", min_value=1, max_value=525600,
                                           required=False, help_text="Leave this blank to use the dataset's default threshold.")

    class Meta:
        model = Monitor
        fields = ["dataset", "identity", "threshold_minutes", "enabled"]
        labels = {"dataset": "Dataset", "identity": "Exact identity value in Elastic", "enabled": "Monitoring enabled"}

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


class AccountCreateForm(UserCreationForm):
    class Meta:
        model = User
        fields = ["username", "email", "role"]


class AccountEditForm(UserChangeForm):
    password = None

    class Meta:
        model = User
        fields = ["email", "role", "is_active"]
