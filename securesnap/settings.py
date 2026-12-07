from pathlib import Path

from decouple import Csv, config

BASE_DIR = Path(__file__).resolve().parent.parent

# Secrets are read from .env (see .env.example). Nothing sensitive is hardcoded
# here, so this file is safe to commit.
SECRET_KEY = config('SECRET_KEY')

DEBUG = config('DEBUG', default=False, cast=bool)

ALLOWED_HOSTS = config('ALLOWED_HOSTS', default='localhost,127.0.0.1', cast=Csv())

# Origins allowed to submit forms. Needed when the dev server is reached through
# an HTTPS tunnel for review, since Django checks the Origin header on POSTs.
CSRF_TRUSTED_ORIGINS = config('CSRF_TRUSTED_ORIGINS', default='', cast=Csv())

INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'accounts',
    'images',
    'purchases',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'securesnap.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
                'purchases.context_processors.cart_count',
            ],
        },
    },
]

WSGI_APPLICATION = 'securesnap.wsgi.application'

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': config('DB_NAME'),
        'USER': config('DB_USER'),
        'PASSWORD': config('DB_PASSWORD'),
        'HOST': config('DB_HOST', default='localhost'),
        'PORT': config('DB_PORT', default='5432'),
    }
}

AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

LANGUAGE_CODE = 'en-us'

# Timestamps are stored in UTC (USE_TZ) and rendered in this zone, so the audit
# log reads in local time instead of five and a half hours behind it.
TIME_ZONE = config('TIME_ZONE', default='Asia/Kolkata')
USE_I18N = True
USE_TZ = True

STATIC_URL = '/static/'
STATICFILES_DIRS = [BASE_DIR / 'static']
STATIC_ROOT = BASE_DIR / 'staticfiles'

MEDIA_URL = '/media/'
MEDIA_ROOT = BASE_DIR / 'media'

LOGIN_URL = '/accounts/login/'
LOGIN_REDIRECT_URL = '/images/'
LOGOUT_REDIRECT_URL = '/accounts/login/'

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

PEXELS_API_KEY = config('PEXELS_API_KEY', default='')

# Brute-force throttling for the login views (see accounts.throttle). The admin
# panel is the higher-value target, so it gets fewer attempts and a longer
# lockout, counted on its own scope.
LOGIN_MAX_ATTEMPTS = config('LOGIN_MAX_ATTEMPTS', default=5, cast=int)
LOGIN_LOCKOUT_SECONDS = config('LOGIN_LOCKOUT_SECONDS', default=300, cast=int)
ADMIN_LOGIN_MAX_ATTEMPTS = config('ADMIN_LOGIN_MAX_ATTEMPTS', default=3, cast=int)
ADMIN_LOGIN_LOCKOUT_SECONDS = config('ADMIN_LOGIN_LOCKOUT_SECONDS', default=900, cast=int)

# Only enable behind a proxy or tunnel that sets X-Forwarded-For itself. Off by
# default: a client can forge that header, and trusting it would let an attacker
# spread login attempts across fake IPs and never trip the lockout.
TRUSTED_PROXY = config('TRUSTED_PROXY', default=False, cast=bool)

# ---------------------------------------------------------------------------
# Security headers and cookie hardening
# ---------------------------------------------------------------------------
X_FRAME_OPTIONS = 'DENY'              # clickjacking
SECURE_CONTENT_TYPE_NOSNIFF = True    # MIME sniffing
SECURE_REFERRER_POLICY = 'same-origin'

# Session and CSRF cookies are not readable by JavaScript, limiting the impact
# of any XSS that slips through.
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_HTTPONLY = False          # the CSRF token is read by forms, not JS
SESSION_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_SAMESITE = 'Lax'

# Sessions expire after 1 hour of inactivity and do not survive browser close.
SESSION_COOKIE_AGE = 3600
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_SAVE_EVERY_REQUEST = True

# Transport security. Enabled automatically whenever DEBUG is off, so a
# production deploy is hardened without further edits.
SECURE_SSL_REDIRECT = not DEBUG
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
SECURE_HSTS_SECONDS = 0 if DEBUG else 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = not DEBUG
SECURE_HSTS_PRELOAD = not DEBUG

# Logging of security-relevant events (failed logins, lockouts, denied
# downloads). Written to logs/security.log for later review.
LOGS_DIR = BASE_DIR / 'logs'
LOGS_DIR.mkdir(exist_ok=True)

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'security': {'format': '{asctime} {levelname} {message}', 'style': '{'},
    },
    'handlers': {
        'security_file': {
            'class': 'logging.FileHandler',
            'filename': LOGS_DIR / 'security.log',
            'formatter': 'security',
        },
    },
    'loggers': {
        'securesnap.security': {
            'handlers': ['security_file'],
            'level': 'INFO',
            'propagate': False,
        },
    },
}
