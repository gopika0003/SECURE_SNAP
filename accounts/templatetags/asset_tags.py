import os

from django import template
from django.contrib.staticfiles import finders
from django.templatetags.static import static

register = template.Library()


@register.simple_tag
def static_v(path):
    """Static URL with a cache-busting stamp taken from the file's mtime.

    The dev server only sends Last-Modified for static files, so browsers
    happily serve a stale style.css or main.js after an edit. Appending the
    mtime changes the URL whenever the file changes, which forces a refetch.
    """
    url = static(path)
    absolute = finders.find(path)
    if absolute:
        try:
            return f"{url}?v={int(os.path.getmtime(absolute))}"
        except OSError:
            pass
    return url
