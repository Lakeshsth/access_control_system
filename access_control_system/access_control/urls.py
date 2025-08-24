
# ===== URLS =====

# access_control/urls.py
from django.urls import path
from . import views

app_name = 'access_control'

urlpatterns = [
    path('', views.AccessControlView.as_view(), name='terminal'),
    path('api/access/', views.AccessControlAPIView.as_view(), name='api'),
    path('admin-dashboard/', views.admin_dashboard, name='admin_dashboard'),
    path('unlock-user/<int:user_id>/', views.unlock_user, name='unlock_user'),
    path('logs/', views.access_logs, name='logs'),
]