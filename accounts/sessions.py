"""Session revocation for blocked and deleted accounts."""

from django.contrib.sessions.models import Session
from django.utils import timezone


def revoke_user_sessions(user):
    """Delete every stored session belonging to a user, returning the count.

    Django's ModelBackend already refuses to resolve a session whose user is
    inactive, so a blocked account is anonymous on its very next request even
    without this. Two things still need it:

    * Unblocking an account would otherwise silently restore its old session,
      including one an attacker had opened before the block.
    * The session rows sit in the database until they expire, holding the
      session key of an account we have decided is untrusted.

    Sessions are stored serialised, so the only way to find a user's sessions is
    to decode them. The set is bounded by unexpired sessions, which is small
    here, but a large deployment would keep a user-to-session index instead.
    """
    revoked = 0
    for session in Session.objects.filter(expire_date__gte=timezone.now()):
        if session.get_decoded().get('_auth_user_id') == str(user.pk):
            session.delete()
            revoked += 1
    return revoked
