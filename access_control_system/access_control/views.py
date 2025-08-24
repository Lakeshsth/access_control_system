from django.shortcuts import render, redirect
from django.http import JsonResponse
from django.contrib.auth.decorators import login_required
from django.contrib.admin.views.decorators import staff_member_required
from django.views.decorators.csrf import csrf_exempt
from django.utils.decorators import method_decorator
from django.views import View
from django.contrib.auth.models import User
from django.db.models import Count, Q
from django.utils import timezone
from datetime import timedelta
import json

from .fsm import AccessControlFSM, Event
from .models import AccessAttempt, UserProfile, UserLockout, AccessSession

def get_client_ip(request):
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        ip = x_forwarded_for.split(',')[0]
    else:
        ip = request.META.get('REMOTE_ADDR')
    return ip

class AccessControlView(View):
    def get(self, request):
        # Get or create session
        session_id = request.session.get('fsm_session_id')
        if not session_id:
            fsm = AccessControlFSM()
            request.session['fsm_session_id'] = fsm.session_id
        else:
            fsm = AccessControlFSM(session_id)
        
        context = {
            'current_state': fsm.get_current_state().value,
            'session_id': fsm.session_id,
            'state_message': fsm._get_state_message(fsm.get_current_state())
        }
        return render(request, 'access_control/terminal.html', context)

@method_decorator(csrf_exempt, name='dispatch')
class AccessControlAPIView(View):
    def post(self, request):
        try:
            data = json.loads(request.body)
            action = data.get('action')
            session_id = data.get('session_id')
            
            if not session_id:
                return JsonResponse({'error': 'Session ID required'}, status=400)
            
            fsm = AccessControlFSM(session_id)
            ip_address = get_client_ip(request)
            
            if action == 'start':
                result = fsm.transition(Event.START)
            elif action == 'enter_credentials':
                username = data.get('username', '').strip()
                password = data.get('password', '').strip()
                
                if not username or not password:
                    return JsonResponse({'error': 'Username and password required'}, status=400)
                
                result = fsm.transition(
                    Event.ENTER_CREDENTIALS,
                    username=username,
                    password=password,
                    ip_address=ip_address
                )
            elif action == 'open_door':
                result = fsm.transition(Event.DOOR_OPENS)
            elif action == 'reset':
                result = fsm.transition(Event.RESET)
            elif action == 'timeout':
                result = fsm.transition(Event.TIMEOUT)
            else:
                return JsonResponse({'error': 'Invalid action'}, status=400)
            
            return JsonResponse(result)
            
        except json.JSONDecodeError:
            return JsonResponse({'error': 'Invalid JSON'}, status=400)
        except Exception as e:
            return JsonResponse({'error': str(e)}, status=500)

@staff_member_required
def admin_dashboard(request):
    # Get statistics
    total_attempts = AccessAttempt.objects.count()
    successful_attempts = AccessAttempt.objects.filter(
        result=AccessAttempt.AttemptResult.SUCCESS
    ).count()
    
    # Recent attempts (last 24 hours)
    yesterday = timezone.now() - timedelta(days=1)
    recent_attempts = AccessAttempt.objects.filter(
        timestamp__gte=yesterday
    ).order_by('-timestamp')[:20]
    
    # Locked accounts
    locked_users = UserLockout.objects.filter(
        locked_until__gt=timezone.now()
    )
    
    # Active sessions
    active_sessions = AccessSession.objects.filter(
        expires_at__gt=timezone.now()
    ).exclude(current_state='idle')
    
    context = {
        'total_attempts': total_attempts,
        'successful_attempts': successful_attempts,
        'success_rate': (successful_attempts / total_attempts * 100) if total_attempts > 0 else 0,
        'recent_attempts': recent_attempts,
        'locked_users': locked_users,
        'active_sessions': active_sessions,
    }
    
    return render(request, 'access_control/admin_dashboard.html', context)

@staff_member_required
def unlock_user(request, user_id):
    if request.method == 'POST':
        try:
            user = User.objects.get(id=user_id)
            lockout, created = UserLockout.objects.get_or_create(user=user)
            lockout.reset_attempts()
            return JsonResponse({'success': True, 'message': f'User {user.username} unlocked'})
        except User.DoesNotExist:
            return JsonResponse({'success': False, 'message': 'User not found'}, status=404)
    return JsonResponse({'success': False, 'message': 'Invalid request'}, status=400)

def access_logs(request):
    attempts = AccessAttempt.objects.all().order_by('-timestamp')[:100]
    return render(request, 'access_control/logs.html', {'attempts': attempts})