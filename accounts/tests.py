"""Verification for the admin-side security controls.

Each test states the threat it covers so the suite doubles as evidence for the
security writeup.
"""

from datetime import date, datetime, timezone as dt_timezone
from unittest import mock

from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from images.models import Image
from purchases.models import Purchase
from .models import AdminAuditLog, UserActivity

User = get_user_model()

ADMIN_PASSWORD = 'AdminPass!2026'
USER_PASSWORD = 'CustomerPass!2026'


class AdminSecurityTests(TestCase):

    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_user(
            'rootadmin', 'admin@example.com', ADMIN_PASSWORD, is_staff=True, is_superuser=True,
        )
        self.customer = User.objects.create_user(
            'buyer', 'buyer@example.com', USER_PASSWORD,
        )

    # -- A3: brute force against the admin login ---------------------------

    @override_settings(ADMIN_LOGIN_MAX_ATTEMPTS=3, ADMIN_LOGIN_LOCKOUT_SECONDS=900)
    def test_admin_login_locks_out_after_limit(self):
        url = reverse('admin_login')
        for _ in range(3):
            self.client.post(url, {'username': 'rootadmin', 'password': 'wrong'})

        # Correct password now, but the lockout must still refuse it.
        response = self.client.post(url, {'username': 'rootadmin', 'password': ADMIN_PASSWORD}, follow=True)
        self.assertNotIn('_auth_user_id', self.client.session)
        self.assertContains(response, 'Too many failed attempts')
        self.assertTrue(AdminAuditLog.objects.filter(action='admin_lockout').exists())

    @override_settings(LOGIN_MAX_ATTEMPTS=5, ADMIN_LOGIN_MAX_ATTEMPTS=3)
    def test_admin_lockout_scope_is_separate_from_customer_login(self):
        """Burning the customer allowance must not lock the admin door, or vice versa."""
        for _ in range(3):
            self.client.post(reverse('admin_login'), {'username': 'buyer', 'password': 'wrong'})

        response = self.client.post(
            reverse('login'), {'username': 'buyer', 'password': USER_PASSWORD}, follow=True,
        )
        self.assertEqual(self.client.session.get('_auth_user_id'), str(self.customer.pk))
        self.assertContains(response, 'Welcome back')

    # -- A4: account enumeration -------------------------------------------

    def test_admin_login_does_not_reveal_valid_non_staff_credentials(self):
        """A correct password on a non-staff account must look like a wrong password."""
        valid_non_staff = self.client.post(
            reverse('admin_login'), {'username': 'buyer', 'password': USER_PASSWORD}, follow=True,
        )
        cache.clear()
        wrong_password = self.client.post(
            reverse('admin_login'), {'username': 'buyer', 'password': 'definitely-wrong'}, follow=True,
        )

        self.assertContains(valid_non_staff, 'Invalid credentials.')
        self.assertContains(wrong_password, 'Invalid credentials.')
        self.assertNotContains(valid_non_staff, 'admins only')
        self.assertNotIn('_auth_user_id', self.client.session)

        # The distinction is still recorded for the reviewer, just not shown.
        self.assertTrue(AdminAuditLog.objects.filter(action='admin_login_denied').exists())

    # -- Blocking actually ends access --------------------------------------

    def test_blocking_a_user_deletes_their_session_row(self):
        """Django's ModelBackend already refuses to resolve an inactive user's
        session, so the user is anonymous on the next request either way. What
        it does not do is delete the stored session, which is what this covers:
        the row is the credential, and it must not outlive the decision to block.
        """
        buyer = self.client
        buyer.login(username='buyer', password=USER_PASSWORD)
        self.assertEqual(Session.objects.count(), 1)

        admin_client = self.client_class()
        admin_client.login(username='rootadmin', password=ADMIN_PASSWORD)
        admin_client.post(reverse('admin_toggle_block', args=[self.customer.pk]))

        self.customer.refresh_from_db()
        self.assertFalse(self.customer.is_active)

        buyer_sessions = [
            s for s in Session.objects.all()
            if s.get_decoded().get('_auth_user_id') == str(self.customer.pk)
        ]
        self.assertEqual(buyer_sessions, [])

        response = buyer.get(reverse('image_list'))
        self.assertFalse(response.wsgi_request.user.is_authenticated)
        self.assertTrue(AdminAuditLog.objects.filter(action='block', target_username='buyer').exists())

    def test_unblocking_does_not_revive_the_old_session(self):
        """Without revocation the pre-block cookie starts working again the
        moment the account is re-enabled, handing back a session the admin
        believed they had ended."""
        buyer = self.client
        buyer.login(username='buyer', password=USER_PASSWORD)

        admin_client = self.client_class()
        admin_client.login(username='rootadmin', password=ADMIN_PASSWORD)
        admin_client.post(reverse('admin_toggle_block', args=[self.customer.pk]))
        admin_client.post(reverse('admin_toggle_block', args=[self.customer.pk]))

        self.customer.refresh_from_db()
        self.assertTrue(self.customer.is_active)

        response = buyer.get(reverse('image_list'))
        self.assertFalse(response.wsgi_request.user.is_authenticated,
                         'the pre-block session must not come back to life')

    # -- Audit trail survives deletion --------------------------------------

    def test_deleting_a_user_keeps_their_activity_records(self):
        UserActivity.log(None, 'login', user=self.customer)
        UserActivity.log(None, 'download', user=self.customer, detail='Server Room')
        self.assertEqual(UserActivity.objects.filter(username='buyer').count(), 2)

        admin_client = self.client_class()
        admin_client.login(username='rootadmin', password=ADMIN_PASSWORD)
        admin_client.post(
            reverse('admin_delete_user', args=[self.customer.pk]),
            {'password': ADMIN_PASSWORD},
        )

        self.assertFalse(User.objects.filter(username='buyer').exists())
        kept = UserActivity.objects.filter(username='buyer')
        self.assertEqual(kept.count(), 2)
        self.assertIsNone(kept.first().user_id)
        self.assertTrue(AdminAuditLog.objects.filter(action='delete', target_username='buyer').exists())

    # -- Step-up authentication ---------------------------------------------

    def test_delete_requires_the_admins_own_password(self):
        admin_client = self.client_class()
        admin_client.login(username='rootadmin', password=ADMIN_PASSWORD)

        response = admin_client.post(
            reverse('admin_delete_user', args=[self.customer.pk]),
            {'password': 'not-the-admin-password'},
            follow=True,
        )

        self.assertTrue(User.objects.filter(username='buyer').exists())
        self.assertContains(response, 'Password incorrect')
        self.assertTrue(AdminAuditLog.objects.filter(action='delete_denied').exists())

    def test_delete_is_not_possible_without_the_confirmation_step(self):
        """A bare GET must show the confirmation page, never perform the delete."""
        admin_client = self.client_class()
        admin_client.login(username='rootadmin', password=ADMIN_PASSWORD)
        response = admin_client.get(reverse('admin_delete_user', args=[self.customer.pk]))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(User.objects.filter(username='buyer').exists())

    # -- Admin accounts are not managed from the panel ----------------------

    def test_admin_accounts_are_not_listed_or_reachable(self):
        other_admin = User.objects.create_user('secondadmin', '', ADMIN_PASSWORD, is_staff=True)
        admin_client = self.client_class()
        admin_client.login(username='rootadmin', password=ADMIN_PASSWORD)

        dashboard = admin_client.get(reverse('admin_dashboard'))
        self.assertContains(dashboard, 'buyer')
        self.assertNotContains(dashboard, 'secondadmin')

        self.assertEqual(admin_client.get(reverse('admin_user_detail', args=[other_admin.pk])).status_code, 404)
        self.assertEqual(admin_client.post(reverse('admin_toggle_block', args=[other_admin.pk])).status_code, 404)
        self.assertEqual(admin_client.post(
            reverse('admin_delete_user', args=[other_admin.pk]), {'password': ADMIN_PASSWORD},
        ).status_code, 404)
        self.assertTrue(User.objects.filter(username='secondadmin').exists())

    # -- Staff are kept out of the storefront -------------------------------

    def test_staff_cannot_reach_customer_pages(self):
        admin_client = self.client_class()
        admin_client.login(username='rootadmin', password=ADMIN_PASSWORD)

        for name in ['image_list', 'cart_view', 'my_purchases', 'checkout']:
            response = admin_client.get(reverse(name))
            self.assertRedirects(response, reverse('admin_dashboard'),
                                 msg_prefix=f'{name} should redirect staff to the dashboard')

    def test_admin_panel_requires_staff(self):
        self.client.login(username='buyer', password=USER_PASSWORD)
        response = self.client.get(reverse('admin_dashboard'))
        self.assertRedirects(response, reverse('admin_login'))


class BlockedUserFeedbackTests(TestCase):

    def setUp(self):
        cache.clear()
        self.customer = User.objects.create_user('buyer', '', USER_PASSWORD)
        self.customer.is_active = False
        self.customer.save(update_fields=['is_active'])

    def test_blocked_user_with_correct_password_is_told_they_are_blocked(self):
        response = self.client.post(
            reverse('login'), {'username': 'buyer', 'password': USER_PASSWORD}, follow=True,
        )
        self.assertContains(response, 'blocked by an administrator')
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_wrong_password_on_a_blocked_account_still_looks_generic(self):
        """The blocked notice must not become an oracle for guessing passwords."""
        response = self.client.post(
            reverse('login'), {'username': 'buyer', 'password': 'wrong'}, follow=True,
        )
        self.assertContains(response, 'Invalid username or password')
        self.assertNotContains(response, 'blocked by an administrator')

    def test_unknown_username_never_shows_the_blocked_notice(self):
        response = self.client.post(
            reverse('login'), {'username': 'ghost', 'password': USER_PASSWORD}, follow=True,
        )
        self.assertNotContains(response, 'blocked by an administrator')

    @override_settings(LOGIN_MAX_ATTEMPTS=3)
    def test_blocked_login_attempts_still_count_toward_the_lockout(self):
        for _ in range(3):
            self.client.post(reverse('login'), {'username': 'buyer', 'password': USER_PASSWORD})
        response = self.client.post(
            reverse('login'), {'username': 'buyer', 'password': USER_PASSWORD}, follow=True,
        )
        self.assertContains(response, 'Too many failed attempts')


class PaginationTests(TestCase):
    """Paginator.previous_page_number raises on page 1, so the arrows have to be
    guarded rather than merely styled as disabled."""

    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_user('rootadmin', '', ADMIN_PASSWORD, is_staff=True)
        self.customer = User.objects.create_user('buyer', '', USER_PASSWORD)
        for i in range(40):
            UserActivity.log(None, 'login', user=self.customer, detail=f'event {i}')
        self.client.login(username='rootadmin', password=ADMIN_PASSWORD)

    def test_dashboard_first_page_renders_with_multiple_pages(self):
        self.assertEqual(self.client.get(reverse('admin_dashboard')).status_code, 200)

    def test_dashboard_last_page_renders(self):
        first = self.client.get(reverse('admin_dashboard'))
        last = first.context['activity_page'].paginator.num_pages
        self.assertGreater(last, 1)
        self.assertEqual(self.client.get(reverse('admin_dashboard'), {'page': last}).status_code, 200)

    def test_user_detail_pages_render(self):
        url = reverse('admin_user_detail', args=[self.customer.pk])
        self.assertEqual(self.client.get(url).status_code, 200)
        self.assertEqual(self.client.get(url, {'page': 2}).status_code, 200)

    def test_audit_log_first_page_renders(self):
        for i in range(30):
            AdminAuditLog.log(None, 'block', actor=self.admin, target_username='buyer')
        self.assertEqual(self.client.get(reverse('admin_audit_log')).status_code, 200)

    def test_out_of_range_and_junk_page_numbers_do_not_crash(self):
        for page in ['0', '-1', '9999', 'abc', '']:
            response = self.client.get(reverse('admin_dashboard'), {'page': page})
            self.assertEqual(response.status_code, 200, f'page={page!r} should not error')

    def test_filters_survive_paging(self):
        response = self.client.get(reverse('admin_dashboard'), {'action': 'login', 'u': 'buyer'})
        self.assertContains(response, 'action=login')
        self.assertContains(response, 'u=buyer')

    def test_pager_does_not_leak_its_own_source_comment(self):
        """{# #} is single-line only in Django; spanning it across lines prints
        the text onto the page instead of commenting it out."""
        response = self.client.get(reverse('admin_dashboard'))
        self.assertNotContains(response, 'Pager shared by the admin tables')
        self.assertNotContains(response, 'EmptyPage')


class DashboardDateTests(TestCase):
    """Today's counts must be based on the local date, not the UTC one."""

    def setUp(self):
        cache.clear()
        User.objects.create_user('rootadmin', '', ADMIN_PASSWORD, is_staff=True)
        self.customer = User.objects.create_user('buyer', '', USER_PASSWORD)

    @override_settings(TIME_ZONE='Asia/Kolkata')
    def test_evening_events_count_against_the_local_day(self):
        # 20:00 UTC on the 8th is 01:30 local on the 9th. Reading the UTC date
        # would look for the 8th and miss the event entirely.
        stamped = datetime(2026, 8, 8, 20, 0, tzinfo=dt_timezone.utc)
        frozen_now = datetime(2026, 8, 8, 19, 30, tzinfo=dt_timezone.utc)

        activity = UserActivity.log(None, 'download', user=self.customer, detail='Server Room')
        UserActivity.objects.filter(pk=activity.pk).update(timestamp=stamped)

        # The clock is frozen for the login too, so the session is issued and
        # read under the same time and does not look expired.
        with mock.patch('django.utils.timezone.now', return_value=frozen_now):
            self.assertEqual(timezone.localdate(), date(2026, 8, 9))
            self.client.login(username='rootadmin', password=ADMIN_PASSWORD)
            response = self.client.get(reverse('admin_dashboard'))
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.context['stats']['downloads_today'], 1)


class ForwardedHeaderTests(TestCase):
    """The throttle key must not be steerable by the caller."""

    def setUp(self):
        cache.clear()
        User.objects.create_user('buyer', '', USER_PASSWORD)

    @override_settings(TRUSTED_PROXY=False, LOGIN_MAX_ATTEMPTS=3)
    def test_spoofed_forwarded_header_cannot_reset_the_lockout(self):
        for i in range(3):
            self.client.post(
                reverse('login'), {'username': 'buyer', 'password': 'wrong'},
                HTTP_X_FORWARDED_FOR=f'10.0.0.{i}',
            )

        response = self.client.post(
            reverse('login'), {'username': 'buyer', 'password': USER_PASSWORD},
            HTTP_X_FORWARDED_FOR='10.0.0.99', follow=True,
        )
        self.assertNotIn('_auth_user_id', self.client.session)
        self.assertContains(response, 'Too many failed attempts')

    @override_settings(TRUSTED_PROXY=True)
    def test_forwarded_header_is_used_when_a_proxy_is_trusted(self):
        self.client.post(
            reverse('login'), {'username': 'buyer', 'password': USER_PASSWORD},
            HTTP_X_FORWARDED_FOR='203.0.113.7, 10.1.1.1',
        )
        self.assertEqual(UserActivity.objects.get(action='login').ip_address, '203.0.113.7')


class ActivityLoggingTests(TestCase):

    def setUp(self):
        cache.clear()
        self.customer = User.objects.create_user('buyer', 'buyer@example.com', USER_PASSWORD)

    def test_failed_login_is_recorded_without_a_user_row(self):
        self.client.post(reverse('login'), {'username': 'buyer', 'password': 'wrong'})
        event = UserActivity.objects.get(action='login_failed')
        self.assertEqual(event.username, 'buyer')
        self.assertIsNone(event.user_id)
        self.assertTrue(event.is_suspicious)

    def test_failed_login_for_unknown_username_is_recorded(self):
        self.client.post(reverse('login'), {'username': 'ghost', 'password': 'wrong'})
        self.assertTrue(UserActivity.objects.filter(action='login_failed', username='ghost').exists())

    def test_denied_download_is_recorded(self):
        image = Image.objects.create(title='Server Room', price=10, image_file='images/none.jpg')
        self.client.login(username='buyer', password=USER_PASSWORD)
        self.client.get(reverse('download_image', args=[image.pk]))
        self.assertTrue(UserActivity.objects.filter(action='download_denied').exists())

    def test_login_records_ip_and_user_agent(self):
        self.client.post(
            reverse('login'), {'username': 'buyer', 'password': USER_PASSWORD},
            HTTP_USER_AGENT='Mozilla/5.0 (TestRunner)',
        )
        event = UserActivity.objects.get(action='login')
        self.assertEqual(event.username, 'buyer')
        self.assertEqual(event.user_agent, 'Mozilla/5.0 (TestRunner)')
        self.assertIsNotNone(event.ip_address)


class PaywallStillHoldsTests(TestCase):
    """The original critical finding must not regress while the admin work lands."""

    def setUp(self):
        self.customer = User.objects.create_user('buyer', '', USER_PASSWORD)
        self.image = Image.objects.create(title='Circuit Board', price=15, image_file='images/none.jpg')

    def test_media_is_not_served_publicly(self):
        self.assertEqual(self.client.get('/media/images/none.jpg').status_code, 404)

    def test_download_denied_without_purchase(self):
        self.client.login(username='buyer', password=USER_PASSWORD)
        self.assertEqual(self.client.get(reverse('download_image', args=[self.image.pk])).status_code, 404)

    def test_another_users_purchase_is_not_downloadable(self):
        other = User.objects.create_user('someone', '', USER_PASSWORD)
        Purchase.objects.create(user=other, image=self.image, is_verified=True)
        self.client.login(username='buyer', password=USER_PASSWORD)
        self.assertEqual(self.client.get(reverse('download_image', args=[self.image.pk])).status_code, 404)
