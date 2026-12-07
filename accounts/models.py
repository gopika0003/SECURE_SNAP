from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import validate_ipv46_address
from django.db import models


def _request_ip(request):
    """Client IP from a request, or None if it is not a usable address."""
    from .throttle import client_ip

    if request is None:
        return None
    ip = client_ip(request)
    try:
        validate_ipv46_address(ip)
    except ValidationError:
        return None
    return ip


class UserActivity(models.Model):
    """Security-relevant events on a customer account.

    ``user`` is nullable on purpose. A failed login has no authenticated user to
    point at, and deleting an account must not erase the record of what it did,
    so the username is snapshotted next to the foreign key rather than being
    read back through it.
    """

    ACTION_CHOICES = [
        ('login',           'Login'),
        ('login_failed',    'Failed login'),
        ('logout',          'Logout'),
        ('register',        'Registration'),
        ('purchase',        'Purchase'),
        ('download',        'Download'),
        ('download_denied', 'Download denied'),
    ]

    # Events that suggest an attack or a policy violation rather than normal use.
    SUSPICIOUS_ACTIONS = ('login_failed', 'download_denied')

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True, blank=True,
        related_name='activities',
    )
    username   = models.CharField(max_length=150, blank=True)
    action     = models.CharField(max_length=20, choices=ACTION_CHOICES, db_index=True)
    detail     = models.CharField(max_length=255, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=300, blank=True)
    timestamp  = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-timestamp']
        verbose_name_plural = 'User activities'

    def __str__(self):
        return f'{self.display_name} - {self.action} @ {self.timestamp}'

    @property
    def display_name(self):
        return self.username or (self.user.username if self.user else 'unknown')

    @property
    def is_suspicious(self):
        return self.action in self.SUSPICIOUS_ACTIONS

    @property
    def account_deleted(self):
        """True when the account behind this record no longer exists."""
        return self.user_id is None and bool(self.username)

    @classmethod
    def log(cls, request, action, user=None, username='', detail=''):
        if user is None and request is not None and request.user.is_authenticated:
            user = request.user
        agent = request.META.get('HTTP_USER_AGENT', '') if request is not None else ''
        return cls.objects.create(
            user=user,
            username=username or (user.username if user else ''),
            action=action,
            detail=detail[:255],
            ip_address=_request_ip(request),
            user_agent=agent[:300],
        )


class AdminAuditLog(models.Model):
    """Privileged actions taken from the admin panel.

    Kept apart from UserActivity because these are the actions most worth
    reviewing after an incident: they are the ones that can destroy data or
    lock people out. Actor and target are stored as text as well as foreign
    keys so the entry outlives the deletion of either account.
    """

    ACTION_CHOICES = [
        ('admin_login',        'Admin login'),
        ('admin_login_failed', 'Failed admin login'),
        ('admin_login_denied', 'Non-admin tried admin login'),
        ('admin_lockout',      'Admin login locked out'),
        ('block',              'Blocked user'),
        ('unblock',            'Unblocked user'),
        ('delete',             'Deleted user'),
        ('delete_denied',      'Delete refused: wrong password'),
    ]

    DESTRUCTIVE_ACTIONS = ('delete', 'block')
    ALERT_ACTIONS = ('admin_login_failed', 'admin_login_denied', 'admin_lockout', 'delete_denied')

    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True, blank=True,
        related_name='admin_actions',
    )
    actor_username  = models.CharField(max_length=150, blank=True)
    action          = models.CharField(max_length=30, choices=ACTION_CHOICES, db_index=True)
    target_username = models.CharField(max_length=150, blank=True)
    detail          = models.CharField(max_length=255, blank=True)
    ip_address      = models.GenericIPAddressField(null=True, blank=True)
    timestamp       = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-timestamp']
        verbose_name_plural = 'Admin audit log'

    def __str__(self):
        return f'{self.actor_username or "anon"} {self.action} {self.target_username} @ {self.timestamp}'

    @property
    def is_alert(self):
        return self.action in self.ALERT_ACTIONS

    @classmethod
    def log(cls, request, action, actor=None, actor_username='', target_username='', detail=''):
        if actor is None and request is not None and request.user.is_authenticated:
            actor = request.user
        return cls.objects.create(
            actor=actor,
            actor_username=actor_username or (actor.username if actor else ''),
            action=action,
            target_username=target_username,
            detail=detail[:255],
            ip_address=_request_ip(request),
        )
