from django.core.management.base import BaseCommand
from access_control.models import CustomUser

class Command(BaseCommand):
    help = 'Create default users'

    def handle(self, *args, **kwargs):
        if not CustomUser.objects.filter(username='admin').exists():
            CustomUser.objects.create_superuser(username='admin', password='admin123')
            self.stdout.write(self.style.SUCCESS('Admin user created successfully.'))
