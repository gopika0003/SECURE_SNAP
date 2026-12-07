from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static

urlpatterns = [
    path('admin/', admin.site.urls),
    path('accounts/', include('accounts.urls')),
    path('images/', include('images.urls')),
    path('purchases/', include('purchases.urls')),
    path('', include('images.urls')),
]

if settings.DEBUG:
    # MEDIA_ROOT is deliberately NOT served here. Original images are paid
    # assets, so they are only reachable through access-controlled views:
    #   images.views.preview_image   - watermarked preview, login required
    #   purchases.views.download_image - original, requires a verified Purchase
    # Serving MEDIA_URL statically would let anyone fetch the full-resolution
    # file directly and bypass payment entirely.
    urlpatterns += static(settings.STATIC_URL, document_root=settings.STATIC_ROOT)