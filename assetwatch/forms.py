import re
import ssl

from cryptography import x509
from django import forms
from django.contrib.auth.forms import UserChangeForm, UserCreationForm

from .models import Asset, Connection, Dataset, Monitor, User


class ConnectionForm(forms.ModelForm):
    elastic_key = forms.CharField(label="کلید API Elasticsearch", required=False, widget=forms.PasswordInput,
                                  help_text="مقدار encoded را وارد کنید. خالی یعنی کلید قبلی حفظ شود.")
    kibana_key = forms.CharField(label="کلید API Kibana", required=False, widget=forms.PasswordInput)
    clear_elastic_key = forms.BooleanField(label="پاک کردن کلید Elasticsearch", required=False)
    clear_kibana_key = forms.BooleanField(label="پاک کردن کلید Kibana", required=False)
    interval_minutes = forms.IntegerField(label="فاصله همگام‌سازی (دقیقه)", min_value=1, max_value=1440)

    class Meta:
        model = Connection
        fields = ["elastic_url", "elastic_key", "clear_elastic_key", "kibana_url", "kibana_key",
                  "clear_kibana_key", "ca_pem", "interval_minutes", "enabled"]
        labels = {"elastic_url": "نشانی Elasticsearch", "kibana_url": "نشانی Kibana / Space",
                  "ca_pem": "گواهی CA خصوصی (PEM)", "enabled": "همگام‌سازی زمان‌بندی‌شده"}
        widgets = {"ca_pem": forms.Textarea(attrs={"rows": 3})}

    def clean(self):
        data = super().clean()
        for service in ("elastic", "kibana"):
            url = data.get(f"{service}_url")
            if url:
                from urllib.parse import urlsplit
                parsed = urlsplit(url)
                if parsed.scheme not in ("http", "https") or parsed.username or parsed.password or parsed.query or parsed.fragment:
                    self.add_error(f"{service}_url", "نشانی HTTP(S) بدون اطلاعات ورود، query یا fragment وارد کنید.")
            key = data.get(f"{service}_key")
            if key and (not re.fullmatch(r"[a-zA-Z0-9_+/=-]{1,2048}", key) or data.get(f"clear_{service}_key")):
                self.add_error(f"{service}_key", "کلید encoded معتبر وارد کنید و گزینه پاک کردن را بردارید.")
        if data.get("enabled") and not data.get("elastic_url"):
            self.add_error("elastic_url", "برای همگام‌سازی، نشانی Elasticsearch لازم است.")
        return data

    def clean_ca_pem(self):
        value = self.cleaned_data["ca_pem"]
        if value:
            try:
                x509.load_pem_x509_certificates(value.encode())
                ssl.create_default_context(cadata=value)
            except (ValueError, ssl.SSLError) as exc:
                raise forms.ValidationError("گواهی CA با قالب PEM معتبر نیست.") from exc
        return value


class DatasetForm(forms.ModelForm):
    threshold_minutes = forms.IntegerField(label="آستانه سکوت (دقیقه)", min_value=1, max_value=525600)
    discovery_hours = forms.IntegerField(label="بازه کشف و بازبینی (ساعت)", min_value=1, max_value=8760)

    class Meta:
        model = Dataset
        fields = ["name", "kind", "index_pattern", "identity_field", "time_field", "filter_field",
                  "filter_value", "threshold_minutes", "discovery_hours", "enabled"]
        labels = {"name": "نام دیتاست", "kind": "نوع جمع‌آوری", "index_pattern": "الگوی ایندکس یا Data Stream",
                  "identity_field": "فیلد هویت فرستنده", "time_field": "فیلد زمان",
                  "filter_field": "فیلد تفکیک دیتاست", "filter_value": "مقدار دقیق فیلتر", "enabled": "پایش فعال"}
        help_texts = {"identity_field": "برای Syslog از فیلد فرستنده اصلی مثل source.ip استفاده کنید.",
                      "time_field": "برای زمان دریافت در Elastic از event.ingested استفاده کنید.",
                      "filter_value": "اگر الگوی ایندکس مخصوص همین دیتاست است، هر دو فیلد فیلتر را خالی بگذارید."}

    def clean_index_pattern(self):
        pattern = self.cleaned_data["index_pattern"]
        if not re.fullmatch(r"[a-zA-Z0-9_.*-]+(,[a-zA-Z0-9_.*-]+)*", pattern):
            raise forms.ValidationError("یک الگوی ایندکس یا چند الگوی جداشده با کاما وارد کنید.")
        return pattern

    def clean(self):
        data = super().clean()
        for field in ("identity_field", "time_field", "filter_field"):
            if data.get(field) and not re.fullmatch(r"[a-zA-Z0-9_@.-]+", data[field]):
                self.add_error(field, "نام فیلد Elasticsearch معتبر نیست.")
        if bool(data.get("filter_field")) != bool(data.get("filter_value")):
            self.add_error("filter_value", "فیلد و مقدار فیلتر باید با هم تنظیم یا خالی شوند.")
        return data


class AssetForm(forms.ModelForm):
    class Meta:
        model = Asset
        fields = ["name", "kind", "address", "location", "owner", "fleet_id", "notes", "active"]
        labels = {"name": "نام دارایی", "kind": "نوع جمع‌آوری", "address": "نشانی یا IP",
                  "location": "محل", "owner": "مالک فنی", "fleet_id": "شناسه Agent در Fleet",
                  "notes": "یادداشت", "active": "دارایی فعال"}
        widgets = {"notes": forms.Textarea(attrs={"rows": 4})}

    def clean_fleet_id(self):
        return self.cleaned_data["fleet_id"] or None


class MonitorForm(forms.ModelForm):
    threshold_minutes = forms.IntegerField(label="آستانه اختصاصی (دقیقه)", min_value=1, max_value=525600,
                                           required=False, help_text="خالی یعنی استفاده از آستانه پیش‌فرض دیتاست.")

    class Meta:
        model = Monitor
        fields = ["dataset", "identity", "threshold_minutes", "enabled"]
        labels = {"dataset": "دیتاست", "identity": "مقدار دقیق هویت در Elastic", "enabled": "پایش فعال"}

    def __init__(self, *args, asset, **kwargs):
        super().__init__(*args, **kwargs)
        self.asset = asset
        if self.instance.pk:
            self.fields["dataset"].disabled = True

    def clean_dataset(self):
        dataset = self.cleaned_data["dataset"]
        if Monitor.objects.filter(asset=self.asset, dataset=dataset).exclude(pk=self.instance.pk).exists():
            raise forms.ValidationError("این دیتاست قبلاً به دارایی وصل شده است.")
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
