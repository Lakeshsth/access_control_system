from enum import Enum
from typing import Dict, Any, Optional
from django.contrib.auth import authenticate
from django.utils import timezone
from .models import AccessSession, UserLockout, AccessAttempt, UserProfile
import uuid

class State(Enum):
    IDLE = "idle"
    WAITING_INPUT = "waiting_input"
    VERIFICATION = "verification"
    ACCESS_GRANTED = "access_granted"
    ACCESS_DENIED = "access_denied"
    DOOR_OPEN = "door_open"

class Event(Enum):
    START = "start"
    ENTER_CREDENTIALS = "enter_credentials"
    VALID_CREDENTIALS = "valid_credentials"
    INVALID_CREDENTIALS = "invalid_credentials"
    DOOR_OPENS = "door_opens"
    RESET = "reset"
    TIMEOUT = "timeout"

class AccessControlFSM:
    def __init__(self, session_id: str = None):
        self.session_id = session_id or str(uuid.uuid4())
        self.session = self._get_or_create_session()
        
        # Define state transitions
        self.transitions = {
            State.IDLE: {
                Event.START: State.WAITING_INPUT
            },
            State.WAITING_INPUT: {
                Event.ENTER_CREDENTIALS: State.VERIFICATION,
                Event.TIMEOUT: State.IDLE
            },
            State.VERIFICATION: {
                Event.VALID_CREDENTIALS: State.ACCESS_GRANTED,
                Event.INVALID_CREDENTIALS: State.ACCESS_DENIED
            },
            State.ACCESS_GRANTED: {
                Event.DOOR_OPENS: State.DOOR_OPEN
            },
            State.ACCESS_DENIED: {
                Event.RESET: State.WAITING_INPUT,
                Event.TIMEOUT: State.IDLE
            },
            State.DOOR_OPEN: {
                Event.TIMEOUT: State.IDLE
            }
        }
    
    def _get_or_create_session(self):
        try:
            session = AccessSession.objects.get(session_id=self.session_id)
            if session.is_expired():
                session.current_state = State.IDLE.value
                session.save()
        except AccessSession.DoesNotExist:
            session = AccessSession.objects.create(session_id=self.session_id)
        return session
    
    def get_current_state(self) -> State:
        return State(self.session.current_state)
    
    def transition(self, event: Event, **kwargs) -> Dict[str, Any]:
        current_state = self.get_current_state()
        
        if event not in self.transitions.get(current_state, {}):
            return {
                'success': False,
                'message': f'Invalid transition: {event.value} from {current_state.value}',
                'current_state': current_state.value
            }
        
        new_state = self.transitions[current_state][event]
        
        # Handle special logic for verification
        if event == Event.ENTER_CREDENTIALS:
            return self._handle_verification(**kwargs)
        
        # Update session state
        self.session.current_state = new_state.value
        self.session.save()
        
        return {
            'success': True,
            'previous_state': current_state.value,
            'current_state': new_state.value,
            'message': self._get_state_message(new_state)
        }
    
    def _handle_verification(self, username: str, password: str, ip_address: str) -> Dict[str, Any]:
        # Update to verification state
        self.session.current_state = State.VERIFICATION.value
        self.session.save()
        
        # Check if user exists and get lockout info
        try:
            from django.contrib.auth.models import User
            user = User.objects.get(username=username)
            lockout, created = UserLockout.objects.get_or_create(user=user)
            
            # Check if account is locked
            if lockout.is_locked():
                self._log_attempt(user, username, ip_address, 
                                AccessAttempt.AttemptResult.FAILED_LOCKED)
                return self._transition_to_denied("Account is temporarily locked")
            
        except User.DoesNotExist:
            self._log_attempt(None, username, ip_address, 
                            AccessAttempt.AttemptResult.FAILED_CREDENTIALS)
            return self._transition_to_denied("Invalid credentials")
        
        # Authenticate user
        user = authenticate(username=username, password=password)
        
        if user is None:
            # Invalid credentials
            lockout.failed_attempts += 1
            max_attempts = 3  # From settings
            
            if lockout.failed_attempts >= max_attempts:
                lockout.lock_account()
                self._log_attempt(None, username, ip_address, 
                                AccessAttempt.AttemptResult.FAILED_LOCKED)
                return self._transition_to_denied("Too many failed attempts. Account locked.")
            else:
                lockout.save()
                self._log_attempt(None, username, ip_address, 
                                AccessAttempt.AttemptResult.FAILED_CREDENTIALS)
                return self._transition_to_denied("Invalid credentials")
        
        # Check user profile constraints
        try:
            profile = UserProfile.objects.get(user=user)
            
            if not profile.is_active_access:
                self._log_attempt(user, username, ip_address, 
                                AccessAttempt.AttemptResult.FAILED_INACTIVE)
                return self._transition_to_denied("Access not active for this user")
            
            if not profile.can_access_at_time():
                self._log_attempt(user, username, ip_address, 
                                AccessAttempt.AttemptResult.FAILED_TIME_RESTRICTION)
                return self._transition_to_denied("Access not allowed at this time")
                
        except UserProfile.DoesNotExist:
            # Create default profile
            UserProfile.objects.create(user=user)
        
        # Successful authentication
        lockout.reset_attempts()
        self.session.user = user
        self.session.current_state = State.ACCESS_GRANTED.value
        self.session.save()
        
        self._log_attempt(user, username, ip_address, 
                        AccessAttempt.AttemptResult.SUCCESS)
        
        return {
            'success': True,
            'previous_state': State.VERIFICATION.value,
            'current_state': State.ACCESS_GRANTED.value,
            'message': f'Access granted for {user.username}',
            'user': user.username,
            'role': getattr(user.userprofile, 'role', 'guest')
        }
    
    def _transition_to_denied(self, message: str) -> Dict[str, Any]:
        self.session.current_state = State.ACCESS_DENIED.value
        self.session.save()
        
        return {
            'success': False,
            'previous_state': State.VERIFICATION.value,
            'current_state': State.ACCESS_DENIED.value,
            'message': message
        }
    
    def _log_attempt(self, user, username, ip_address, result):
        AccessAttempt.objects.create(
            user=user,
            username_attempted=username,
            ip_address=ip_address,
            result=result
        )
    
    def _get_state_message(self, state: State) -> str:
        messages = {
            State.IDLE: "System ready. Press start to begin.",
            State.WAITING_INPUT: "Please enter your credentials.",
            State.VERIFICATION: "Verifying credentials...",
            State.ACCESS_GRANTED: "Access granted! Door opening...",
            State.ACCESS_DENIED: "Access denied. Please try again or contact administrator.",
            State.DOOR_OPEN: "Door is open. Please proceed."
        }
        return messages.get(state, "Unknown state")
    
    def reset(self):
        """Reset FSM to idle state"""
        self.session.current_state = State.IDLE.value
        self.session.user = None
        self.session.save()