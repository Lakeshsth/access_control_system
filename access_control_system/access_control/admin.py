from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.contrib.auth.models import User
from .models import UserProfile, AccessAttempt, UserLockout, AccessSession

class UserProfileInline(admin.StackedInline):
    model = UserProfile
    can_delete = False

class UserAdmin(BaseUserAdmin):
    inlines = (UserProfileInline,)
    list_display = ('username', 'email', 'first_name', 'last_name', 'is_staff', 'get_role')
    
    def get_role(self, obj):
        try:
            return obj.userprofile.role
        except UserProfile.DoesNotExist:
            return 'No Profile'
    get_role.short_description = 'Role'

@admin.register(AccessAttempt)
class AccessAttemptAdmin(admin.ModelAdmin):
    list_display = ('username_attempted', 'result', 'ip_address', 'timestamp')
    list_filter = ('result', 'timestamp')
    search_fields = ('username_attempted', 'ip_address')
    readonly_fields = ('timestamp',)

@admin.register(UserLockout)
class UserLockoutAdmin(admin.ModelAdmin):
    list_display = ('user', 'failed_attempts', 'locked_until', 'is_locked')
    list_filter = ('locked_until',)
    actions = ['unlock_users']
    
    def unlock_users(self, request, queryset):
        for lockout in queryset:
            lockout.reset_attempts()
        self.message_user(request, f"Unlocked {queryset.count()} users")
    unlock_users.short_description = "Unlock selected users"

@admin.register(AccessSession)
class AccessSessionAdmin(admin.ModelAdmin):
    list_display = ('session_id', 'user', 'current_state', 'created_at', 'expires_at')
    list_filter = ('current_state', 'created_at')
    readonly_fields = ('session_id', 'created_at')

# Re-register UserAdmin
admin.site.unregister(User)
admin.site.register(User, UserAdmin)

# ===== APPS CONFIG =====

# access_control/apps.py
from django.apps import AppConfig

class AccessControlConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'access_control'

# ===== MANAGEMENT COMMAND =====

# access_control/management/commands/create_sample_data.py
from django.core.management.base import BaseCommand
from django.contrib.auth.models import User
from access_control.models import UserProfile, UserRole
from datetime import time

class Command(BaseCommand):
    help = 'Create sample users and data for testing'

    def handle(self, *args, **options):
        # Create admin user
        admin_user, created = User.objects.get_or_create(
            username='admin',
            defaults={
                'email': 'admin@example.com',
                'first_name': 'System',
                'last_name': 'Administrator',
                'is_staff': True,
                'is_superuser': True
            }
        )
        if created:
            admin_user.set_password('admin123')
            admin_user.save()
            UserProfile.objects.create(
                user=admin_user,
                role=UserRole.ADMIN,
                card_id='ADMIN001'
            )
            self.stdout.write(f'Created admin user: admin/admin123')

        # Create staff user
        staff_user, created = User.objects.get_or_create(
            username='staff',
            defaults={
                'email': 'staff@example.com',
                'first_name': 'Staff',
                'last_name': 'Member'
            }
        )
        if created:
            staff_user.set_password('staff123')
            staff_user.save()
            UserProfile.objects.create(
                user=staff_user,
                role=UserRole.STAFF,
                card_id='STAFF001',
                access_start_time=time(9, 0),  # 9 AM
                access_end_time=time(17, 0)    # 5 PM
            )
            self.stdout.write(f'Created staff user: staff/staff123')

        # Create guest user
        guest_user, created = User.objects.get_or_create(
            username='guest',
            defaults={
                'email': 'guest@example.com',
                'first_name': 'Guest',
                'last_name': 'User'
            }
        )
        if created:
            guest_user.set_password('guest123')
            guest_user.save()
            UserProfile.objects.create(
                user=guest_user,
                role=UserRole.GUEST,
                card_id='GUEST001',
                access_start_time=time(10, 0),  # 10 AM
                access_end_time=time(16, 0)     # 4 PM
            )
            self.stdout.write(f'Created guest user: guest/guest123')

        self.stdout.write(
            self.style.SUCCESS('Sample data created successfully!')
        )