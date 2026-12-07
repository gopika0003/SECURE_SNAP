from django.contrib import admin
from .models import Image

@admin.register(Image)
class ImageAdmin(admin.ModelAdmin):
    list_display  = ['title', 'price', 'is_active', 'uploaded_at']
    list_filter   = ['is_active']
    search_fields = ['title', 'description']
