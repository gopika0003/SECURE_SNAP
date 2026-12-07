import logging

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, login, logout
from django.contrib.auth.forms import AuthenticationForm
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from . import throttle
from .decorators import admin_required, customer_only
from .forms import RegisterForm
from .models import AdminAuditLog, UserActivity
from .sessions import revoke_user_sessions

security_log = logging.getLogger('securesnap.security')

User = get_user_model()


def _blocked_account(username, password):
    """The account behind a failed login, if it failed only because it is blocked.

    The password is checked before the message changes. Someone who supplies the
    right password has already proved the account is theirs, so telling them it
    was blocked reveals nothing they did not know. An attacker guessing passwords
    still gets the generic failure, so this does not become a way to discover
    which usernames exist or which have been blocked.
    """
    try:
        user = User.objects.get(username=username)
    except User.DoesNotExist:
        return None
    if user.is_active or not user.check_password(password):
        return None
    return user


@customer_only
def register_view(request):
    if request.user.is_authenticated:
        return redirect('image_list')
    if request.method == 'POST':
        form = RegisterForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            UserActivity.log(request, 'register', user=user)
            security_log.info(
                'REGISTER_SUCCESS user=%s ip=%s',
                user.username, throttle.client_ip(request),
            )
            messages.success(request, f'Welcome, {user.username}!')
            return redirect('image_list')
    else:
        form = RegisterForm()
    return render(request, 'accounts/register.html', {'form': form})


def login_view(request):
    if request.user.is_authenticated:
        return redirect('admin_dashboard' if request.user.is_staff else 'image_list')

    if request.method == 'POST':
        username = request.POST.get('username', '')

        # Refuse further attempts once this user/IP pair is locked out, before
        # any password is checked.
        if throttle.is_locked_out(request, username):
            security_log.warning(
                'LOGIN_BLOCKED user=%s ip=%s reason=locked_out',
                username, throttle.client_ip(request),
            )
            messages.error(
                request,
                'Too many failed attempts. Please try again in a few minutes.',
            )
            return render(request, 'accounts/login.html',
                          {'form': AuthenticationForm()})

        form = AuthenticationForm(data=request.POST)
        if form.is_valid():
            user = form.get_user()
            login(request, user)
            throttle.clear(request, username)
            security_log.info(
                'LOGIN_SUCCESS user=%s ip=%s',
                user.username, throttle.client_ip(request),
            )
            messages.success(request, f'Welcome back, {user.username}!')
            if user.is_staff:
                return redirect('admin_dashboard')
            return redirect('image_list')

        attempts = throttle.record_failure(request, username)

        # A blocked user with the right password is told so, rather than being
        # left to guess at "invalid username or password" forever. The attempt
        # still counts toward the lockout: the branch is reached by anyone
        # posting to this form, so it must not become an unthrottled way to test
        # passwords against a blocked account.
        blocked = _blocked_account(username, request.POST.get('password', ''))
        if blocked is not None:
            UserActivity.log(request, 'login_failed', user=blocked,
                             detail='account is blocked')
            security_log.warning(
                'LOGIN_BLOCKED_ACCOUNT user=%s ip=%s',
                blocked.username, throttle.client_ip(request),
            )
            messages.error(
                request,
                'This account has been blocked by an administrator. '
                'Please contact support if you think this is a mistake.',
            )
            return render(request, 'accounts/login.html', {'form': AuthenticationForm()})

        UserActivity.log(request, 'login_failed', username=username[:150],
                         detail=f'attempt {attempts}')
        remaining = max(0, settings.LOGIN_MAX_ATTEMPTS - attempts)
        if remaining:
            # Deliberately does not say which of the two was wrong: revealing
            # that a username exists helps an attacker enumerate accounts.
            messages.error(
                request,
                f'Invalid username or password. {remaining} attempt(s) remaining.',
            )
        else:
            messages.error(
                request,
                'Too many failed attempts. Please try again in a few minutes.',
            )
    else:
        form = AuthenticationForm()
    return render(request, 'accounts/login.html', {'form': form})


@require_POST
def logout_view(request):
    """POST only. A GET logout can be triggered by any third-party page (an
    <img> tag is enough), which is cross-site request forgery."""
    username = request.user.username
    was_staff = request.user.is_staff
    logout(request)
    security_log.info('LOGOUT user=%s ip=%s', username, throttle.client_ip(request))
    messages.info(request, 'You have been logged out.')
    return redirect('admin_login' if was_staff else 'login')


# ---------------------------------------------------------------------------
# Admin panel (separate from Django's built-in /admin/)
# ---------------------------------------------------------------------------

ACTIVITY_PAGE_SIZE = 12


def admin_login_view(request):
    """Admin sign-in.

    Two rules separate this from the customer login. It is throttled on its own
    scope with a tighter limit, because it is the highest-value account on the
    system. And every rejection returns the same message: telling a caller that
    the password was right but the account is not an admin would confirm a valid
    credential pair, which is the account enumeration problem the customer login
    already avoids.
    """
    if request.user.is_authenticated and request.user.is_staff:
        return redirect('admin_dashboard')

    generic_error = 'Invalid credentials.'

    if request.method == 'POST':
        username = request.POST.get('username', '')

        if throttle.is_locked_out(request, username, scope=throttle.ADMIN):
            security_log.warning(
                'ADMIN_LOGIN_BLOCKED user=%s ip=%s reason=locked_out',
                username, throttle.client_ip(request),
            )
            AdminAuditLog.log(request, 'admin_lockout', actor_username=username,
                              target_username=username, detail='locked out')
            messages.error(request, 'Too many failed attempts. Please try again later.')
            return render(request, 'accounts/admin_login.html', {'form': AuthenticationForm()})

        form = AuthenticationForm(data=request.POST)
        user = form.get_user() if form.is_valid() else None

        if user is not None and user.is_staff:
            login(request, user)
            throttle.clear(request, username, scope=throttle.ADMIN)
            AdminAuditLog.log(request, 'admin_login', actor=user)
            security_log.info(
                'ADMIN_LOGIN_SUCCESS user=%s ip=%s',
                user.username, throttle.client_ip(request),
            )
            return redirect('admin_dashboard')

        # A real account with the right password but no staff flag is recorded
        # as its own event, so the pattern is visible to a reviewer even though
        # the caller cannot tell it apart from a wrong password.
        if user is not None:
            AdminAuditLog.log(request, 'admin_login_denied', actor_username=user.username,
                              target_username=user.username, detail='valid password, not staff')
            security_log.warning(
                'ADMIN_LOGIN_DENIED user=%s ip=%s reason=not_staff',
                user.username, throttle.client_ip(request),
            )
        else:
            AdminAuditLog.log(request, 'admin_login_failed', actor_username=username[:150],
                              target_username=username[:150])

        attempts = throttle.record_failure(request, username, scope=throttle.ADMIN)
        max_attempts, _ = throttle.limits(throttle.ADMIN)
        if attempts >= max_attempts:
            messages.error(request, 'Too many failed attempts. Please try again later.')
        else:
            messages.error(request, generic_error)
        return render(request, 'accounts/admin_login.html', {'form': AuthenticationForm()})

    return render(request, 'accounts/admin_login.html', {'form': AuthenticationForm()})


def _activity_feed(request, base_queryset):
    """Filter and paginate an activity queryset from the request's query string."""
    action = request.GET.get('action', '')
    who = request.GET.get('u', '').strip()

    feed = base_queryset
    if action in dict(UserActivity.ACTION_CHOICES):
        feed = feed.filter(action=action)
    if who:
        feed = feed.filter(username__icontains=who)

    page = Paginator(feed, ACTIVITY_PAGE_SIZE).get_page(request.GET.get('page'))
    return page, action, who


@admin_required
def admin_dashboard(request):
    people = User.objects.filter(is_staff=False)
    users = people.annotate(activity_count=Count('activities')).order_by('-date_joined')

    # localdate, not now().date(): timestamps are stored in UTC, and the
    # __date lookup compares against the local date, so using the UTC date here
    # would count the wrong day for anything logged after 18:30 local.
    today = timezone.localdate()
    day_activity = UserActivity.objects.filter(timestamp__date=today)
    stats = {
        'total_users':   people.count(),
        'active_users':  people.filter(is_active=True).count(),
        'blocked_users': people.filter(is_active=False).count(),
        'logins_today':      day_activity.filter(action='login').count(),
        'failed_today':      day_activity.filter(action='login_failed').count(),
        'downloads_today':   day_activity.filter(action='download').count(),
        'denied_today':      day_activity.filter(action='download_denied').count(),
        'total_activity':    UserActivity.objects.count(),
    }

    # Staff events belong in the admin audit log, not the customer feed. The
    # null check keeps events whose account has since been deleted.
    customer_activity = (UserActivity.objects
                         .filter(Q(user__is_staff=False) | Q(user__isnull=True))
                         .select_related('user'))
    page, action_filter, user_filter = _activity_feed(request, customer_activity)

    return render(request, 'accounts/admin_dashboard.html', {
        'users': users,
        'stats': stats,
        'activity_page': page,
        'action_filter': action_filter,
        'user_filter': user_filter,
        'action_choices': UserActivity.ACTION_CHOICES,
        'admin_log': AdminAuditLog.objects.select_related('actor')[:10],
    })


@admin_required
def admin_user_detail(request, user_id):
    # Staff accounts are not managed from this panel, so they are not reachable
    # through it either.
    target = get_object_or_404(User, id=user_id, is_staff=False)
    page, action_filter, _ = _activity_feed(request, target.activities.select_related('user'))

    labels = dict(UserActivity.ACTION_CHOICES)
    summary = [
        {'label': labels.get(row['action'], row['action']), 'n': row['n']}
        for row in target.activities.values('action').annotate(n=Count('id')).order_by('-n')
    ]

    return render(request, 'accounts/admin_user_detail.html', {
        'target': target,
        'activity_page': page,
        'action_filter': action_filter,
        'action_choices': UserActivity.ACTION_CHOICES,
        'admin_log': AdminAuditLog.objects.filter(target_username=target.username)[:10],
        'summary': summary,
    })


@admin_required
@require_POST
def admin_toggle_block(request, user_id):
    target = get_object_or_404(User, id=user_id, is_staff=False)
    target.is_active = not target.is_active
    target.save(update_fields=['is_active'])

    if target.is_active:
        AdminAuditLog.log(request, 'unblock', target_username=target.username)
        messages.success(request, f'{target.username} unblocked.')
    else:
        # Clearing the flag stops future logins. Revoking the sessions ends the
        # ones already open, and stops an old session reviving on unblock.
        revoked = revoke_user_sessions(target)
        AdminAuditLog.log(request, 'block', target_username=target.username,
                          detail=f'{revoked} session(s) revoked')
        messages.success(request, f'{target.username} blocked and signed out of {revoked} session(s).')

    security_log.warning(
        'ADMIN_%s_USER admin=%s target=%s ip=%s',
        'UNBLOCK' if target.is_active else 'BLOCK',
        request.user.username, target.username, throttle.client_ip(request),
    )
    return redirect('admin_dashboard')


@admin_required
def admin_delete_user(request, user_id):
    """Delete an account, behind a step-up password check.

    Deletion is the one irreversible action in the panel. Requiring the admin's
    own password means a stolen or left-open session is not enough on its own,
    and a failed attempt is recorded rather than silently ignored.
    """
    target = get_object_or_404(User, id=user_id, is_staff=False)

    if request.method == 'POST':
        if not request.user.check_password(request.POST.get('password', '')):
            AdminAuditLog.log(request, 'delete_denied', target_username=target.username,
                              detail='wrong admin password')
            security_log.warning(
                'ADMIN_DELETE_DENIED admin=%s target=%s ip=%s reason=bad_password',
                request.user.username, target.username, throttle.client_ip(request),
            )
            messages.error(request, 'Password incorrect. The account was not deleted.')
            return render(request, 'accounts/admin_confirm_delete.html', {'target': target})

        username = target.username
        revoked = revoke_user_sessions(target)
        activity_kept = target.activities.count()
        target.delete()

        AdminAuditLog.log(request, 'delete', target_username=username,
                          detail=f'{revoked} session(s) revoked, {activity_kept} activity record(s) retained')
        security_log.warning(
            'ADMIN_DELETE_USER admin=%s target=%s ip=%s',
            request.user.username, username, throttle.client_ip(request),
        )
        messages.success(request, f'{username} deleted. Their activity history was kept for audit.')
        return redirect('admin_dashboard')

    return render(request, 'accounts/admin_confirm_delete.html', {'target': target})


@admin_required
def admin_audit_log(request):
    """Full admin audit trail, separate from the customer activity feed."""
    entries = AdminAuditLog.objects.select_related('actor')
    action = request.GET.get('action', '')
    if action in dict(AdminAuditLog.ACTION_CHOICES):
        entries = entries.filter(action=action)
    page = Paginator(entries, 25).get_page(request.GET.get('page'))
    return render(request, 'accounts/admin_audit_log.html', {
        'page_obj': page,
        'action_filter': action,
        'action_choices': AdminAuditLog.ACTION_CHOICES,
    })
