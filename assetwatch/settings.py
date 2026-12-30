import os
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("ASSETWATCH_DATA_DIR", BASE_DIR / "var")).resolve()
DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)


def installation_secret():
    configured = os.environ.get("ASSETWATCH_SECRET_KEY")
    if configured:
        return configured
    path = DATA_DIR / "secret-key"
    if not path.exists():
        with TemporaryDirectory(dir=DATA_DIR) as directory:
            candidate = Path(directory) / "secret-key"
            candidate.touch(mode=0o600)
            candidate.write_text(secrets.token_urlsafe(64))
            try:
                # Windows rename and POSIX hard links both refuse to overwrite a concurrent winner.
                if os.name == "nt":
                    candidate.rename(path)
                else:
                    os.link(candidate, path)
            except FileExistsError:
                pass
    return path.read_text().strip()


SECRET_KEY = installation_secret()
DEBUG = os.environ.get("ASSETWATCH_DEBUG") == "1"
ALLOWED_HOSTS = os.environ.get("ASSETWATCH_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1]").split(",")
CSRF_TRUSTED_ORIGINS = [value for value in os.environ.get("ASSETWATCH_CSRF_ORIGINS", "").split(",") if value]
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = os.environ.get("ASSETWATCH_HTTPS") == "1"
if SESSION_COOKIE_SECURE:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"

INSTALLED_APPS = [
    "django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions",
    "django.contrib.messages", "django.contrib.staticfiles", "assetwatch",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
ROOT_URLCONF = "assetwatch.urls"
WSGI_APPLICATION = "assetwatch.wsgi.application"
TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages",
    ]},
}]
DATABASES = {"default": {
    "ENGINE": "django.db.backends.sqlite3",
    "NAME": DATA_DIR / "assetwatch.sqlite3",
    "OPTIONS": {"timeout": 20, "transaction_mode": "IMMEDIATE"},
}}
AUTH_USER_MODEL = "assetwatch.User"
AUTH_PASSWORD_VALIDATORS = [{"NAME": "django.contrib.auth.password_validation." + name} for name in (
    "UserAttributeSimilarityValidator", "MinimumLengthValidator",
    "CommonPasswordValidator", "NumericPasswordValidator",
)]
LANGUAGE_CODE = "en"
TIME_ZONE = os.environ.get("ASSETWATCH_TIME_ZONE", "Asia/Tehran")
USE_I18N = True
USE_TZ = True
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "dashboard"
LOGOUT_REDIRECT_URL = "login"

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "assetwatch": {"format": "{asctime} [{levelname}] {name}: {message}", "style": "{"},
    },
    "handlers": {
        "assetwatch_console": {"class": "logging.StreamHandler", "formatter": "assetwatch"},
    },
    "loggers": {
        "assetwatch": {"handlers": ["assetwatch_console"], "level": "INFO", "propagate": False},
    },
}
