from django.contrib.auth.signals import user_logged_in, user_logged_out
from django.dispatch import receiver

from .models import UserActivity


@receiver(user_logged_in)
def log_login(sender, request, user, **kwargs):
    UserActivity.log(request, 'login', user=user)


@receiver(user_logged_out)
def log_logout(sender, request, user, **kwargs):
    if user is not None:
        UserActivity.log(request, 'logout', user=user)
