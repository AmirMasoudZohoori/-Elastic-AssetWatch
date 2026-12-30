from django.contrib.auth import views as auth
from django.templatetags.static import static
from django.urls import path, reverse_lazy
from django.views.generic import RedirectView

from . import views
from .forms import SignInForm, UserPasswordForm

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("favicon.ico", RedirectView.as_view(url=static("assetwatch/mark.svg"))),
    path("login/", auth.LoginView.as_view(authentication_form=SignInForm, template_name="assetwatch/login.html"), name="login"),
    path("logout/", auth.LogoutView.as_view(), name="logout"),
    path("password/", auth.PasswordChangeView.as_view(
        form_class=UserPasswordForm, template_name="assetwatch/password.html", success_url=reverse_lazy("dashboard"),
    ), name="password"),
    path("assets/", views.assets, name="assets"),
    path("assets/new/", views.asset_edit, name="asset_new"),
    path("assets/<int:pk>/", views.asset_detail, name="asset_detail"),
    path("assets/<int:pk>/edit/", views.asset_edit, name="asset_edit"),
    path("assets/<int:asset_pk>/datasets/new/", views.monitor_edit, name="monitor_new"),
    path("assets/<int:asset_pk>/datasets/<int:pk>/edit/", views.monitor_edit, name="monitor_edit"),
    path("datasets/", views.datasets, name="datasets"),
    path("datasets/discover/", views.dataset_catalog, name="dataset_catalog"),
    path("datasets/new/", views.dataset_edit, name="dataset_new"),
    path("datasets/<int:pk>/edit/", views.dataset_edit, name="dataset_edit"),
    path("coverage/", views.coverage, name="coverage"),
    path("discovery/", views.discovery, name="discovery"),
    path("discovery/logs/<int:pk>/import/", views.import_discovery, name="import_discovery"),
    path("alerts/", views.alerts, name="alerts"),
    path("alerts/export/", views.alert_csv, name="alert_csv"),
    path("alerts/<int:pk>/ack/", views.acknowledge, name="acknowledge"),
    path("settings/", views.settings_view, name="settings"),
    path("settings/test/", views.test_connection, name="test_connection"),
    path("sync/", views.request_sync, name="request_sync"),
    path("users/", views.accounts, name="accounts"),
    path("users/new/", views.account_edit, name="account_new"),
    path("users/<int:pk>/edit/", views.account_edit, name="account_edit"),
    path("users/<int:pk>/password/", views.account_password, name="account_password"),
]
