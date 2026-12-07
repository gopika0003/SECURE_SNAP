from django.urls import path
from . import views

urlpatterns = [
    path('register/', views.register_view, name='register'),
    path('login/',    views.login_view,    name='login'),
    path('logout/',   views.logout_view,   name='logout'),

    path('admin/login/',                     views.admin_login_view,     name='admin_login'),
    path('admin/dashboard/',                 views.admin_dashboard,      name='admin_dashboard'),
    path('admin/audit/',                     views.admin_audit_log,      name='admin_audit_log'),
    path('admin/user/<int:user_id>/',        views.admin_user_detail,    name='admin_user_detail'),
    path('admin/user/<int:user_id>/block/',  views.admin_toggle_block,   name='admin_toggle_block'),
    path('admin/user/<int:user_id>/delete/', views.admin_delete_user,    name='admin_delete_user'),
]
