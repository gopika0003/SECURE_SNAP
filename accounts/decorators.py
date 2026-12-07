from functools import wraps
from django.contrib import messages
from django.shortcuts import redirect
from django.urls import reverse

def login_required_message(message_text="Please log in or create an account to continue."):
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(request, *args, **kwargs):
            if not request.user.is_authenticated:
                messages.info(request, message_text)
                return redirect(f"{reverse('login')}?next={request.path}")
            return view_func(request, *args, **kwargs)
        return wrapper
    return decorator


def admin_required(view_func):
    """Staff-only. Anyone else is sent to the admin login, not the customer one."""
    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        if not (request.user.is_authenticated and request.user.is_staff and request.user.is_active):
            messages.error(request, "Admin access required.")
            return redirect('admin_login')
        return view_func(request, *args, **kwargs)
    return wrapper


def customer_only(view_func):
    """Keep staff out of the storefront.

    Admin accounts exist to moderate the marketplace, not to shop in it. Hiding
    the browse, cart and purchase links in the navigation is presentation only,
    so the rule is enforced here as well: an admin who types the URL is sent
    back to the dashboard.
    """
    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        if request.user.is_authenticated and request.user.is_staff:
            messages.info(request, "Admin accounts use the dashboard, not the storefront.")
            return redirect('admin_dashboard')
        return view_func(request, *args, **kwargs)
    return wrapper
