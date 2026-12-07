from django.contrib import admin

from .models import AdminAuditLog, UserActivity


@admin.register(UserActivity)
class UserActivityAdmin(admin.ModelAdmin):
    list_display  = ['timestamp', 'display_name', 'action', 'ip_address', 'detail']
    list_filter   = ['action', 'timestamp']
    search_fields = ['username', 'detail', 'ip_address']
    # Audit records are evidence: readable here, never editable.
    readonly_fields = [f.name for f in UserActivity._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(AdminAuditLog)
class AdminAuditLogAdmin(admin.ModelAdmin):
    list_display  = ['timestamp', 'actor_username', 'action', 'target_username', 'ip_address']
    list_filter   = ['action', 'timestamp']
    search_fields = ['actor_username', 'target_username', 'detail']
    readonly_fields = [f.name for f in AdminAuditLog._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
