"""Brute-force protection for the login views.

Failed attempts are counted per (scope, username, client IP) in the cache. Once
the configured limit is reached the pair is locked out for a cooldown period, so
an attacker cannot try passwords indefinitely. A successful login clears the
counter.

Scopes keep the two front doors separate. The admin panel is the higher-value
target, so it gets a lower attempt limit and a longer lockout, and burning
through the customer login's allowance does not consume the admin one.
"""

import logging

from django.conf import settings
from django.core.cache import cache

security_log = logging.getLogger('securesnap.security')

LOGIN = 'login'
ADMIN = 'admin'


def client_ip(request):
    """The caller's IP, used as part of the throttle key.

    ``X-Forwarded-For`` is only honoured when the app is knowingly deployed
    behind a proxy that sets it (``TRUSTED_PROXY``). A client can put anything in
    that header, so trusting it on a directly exposed server would let an
    attacker send a different value on every request and never accumulate
    failures against one key: the lockout would count to five forever without
    ever firing.
    """
    if getattr(settings, 'TRUSTED_PROXY', False):
        forwarded = request.META.get('HTTP_X_FORWARDED_FOR', '')
        if forwarded:
            return forwarded.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR', 'unknown')


def limits(scope):
    """(max attempts, lockout seconds) for a scope."""
    if scope == ADMIN:
        return settings.ADMIN_LOGIN_MAX_ATTEMPTS, settings.ADMIN_LOGIN_LOCKOUT_SECONDS
    return settings.LOGIN_MAX_ATTEMPTS, settings.LOGIN_LOCKOUT_SECONDS


def _key(username, ip, scope):
    return f'{scope}-attempts:{username or "-"}:{ip}'


def is_locked_out(request, username, scope=LOGIN):
    max_attempts, _ = limits(scope)
    attempts = cache.get(_key(username, client_ip(request), scope), 0)
    return attempts >= max_attempts


def seconds_remaining(request, username, scope=LOGIN):
    _, lockout = limits(scope)
    key = _key(username, client_ip(request), scope)
    ttl = cache.ttl(key) if hasattr(cache, 'ttl') else None
    return ttl if ttl else lockout


def record_failure(request, username, scope=LOGIN):
    max_attempts, lockout = limits(scope)
    ip = client_ip(request)
    key = _key(username, ip, scope)
    attempts = cache.get(key, 0) + 1
    cache.set(key, attempts, lockout)
    security_log.info(
        'LOGIN_FAILED scope=%s user=%s ip=%s attempt=%s/%s',
        scope, username, ip, attempts, max_attempts,
    )
    if attempts >= max_attempts:
        security_log.warning(
            'LOGIN_LOCKOUT scope=%s user=%s ip=%s locked_for=%ss',
            scope, username, ip, lockout,
        )
    return attempts


def clear(request, username, scope=LOGIN):
    cache.delete(_key(username, client_ip(request), scope))
