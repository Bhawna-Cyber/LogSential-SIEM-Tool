from collections import defaultdict, deque
from datetime import datetime

class BehaviorProfile:
    """Stores the baseline behavioral profile for a single IP."""
    def __init__(self):
        self.login_hours = set()
        self.event_types = set()
        self.event_history = deque(maxlen=50) # Rolling queue of last 50 events
        self.total_events = 0

class BehaviorEngine:
    """
    Phase 4 UEBA (User and Entity Behavior Analytics) Engine.
    Builds a baseline of 'normal' behavior per IP and detects deviations.
    """
    def __init__(self, learning_threshold=5, debug=False):
        # ip -> BehaviorProfile
        self.profiles = defaultdict(BehaviorProfile)
        
        # How many events we need to see before we start alerting
        self.learning_threshold = learning_threshold
        self.debug = debug

    def evaluate(self, event):
        """
        Ingests an event, updates the IP's profile, and checks for anomalies.
        Returns a list of anomaly alert strings.
        """
        alerts = []
        if not event:
            return alerts
            
        ip = event.get('ip')
        event_type = event.get('event_type')
        timestamp = event.get('timestamp')

        if not timestamp:
            return alerts

        profile = self.profiles[ip]
        
        # 1. Anomaly Detection (only active after learning phase)
        if profile.total_events >= self.learning_threshold:
            
            # Anomaly A: Unusual Login Time
            if 'LOGIN' in event_type:
                if timestamp.hour not in profile.login_hours:
                    alerts.append(f"[ANOMALY][MEDIUM] Unusual login time ({timestamp.strftime('%H:%M:%S')}) from {ip}")
            
            # Anomaly B: Rare/New Event Type
            if event_type not in profile.event_types:
                alerts.append(f"[ANOMALY][LOW] First time seeing event type '{event_type}' from {ip}")
                
            # Anomaly C: Sudden Spike in Activity
            if len(profile.event_history) == 50:
                oldest_event_time = profile.event_history[0]
                time_diff = (timestamp - oldest_event_time).total_seconds()
                
                # If 50 events happened in less than 5 seconds, that's an unusual spike
                if time_diff < 5.0:
                    # Clear history slightly so we don't spam this specific anomaly
                    profile.event_history.clear()
                    alerts.append(f"[ANOMALY][HIGH] Massive deviation in request rate from {ip}")

        # 2. Update Profile Baseline (Learning)
        profile.total_events += 1
        profile.event_history.append(timestamp)
        profile.event_types.add(event_type)
        
        if 'LOGIN' in event_type:
            profile.login_hours.add(timestamp.hour)

        if self.debug and profile.total_events == self.learning_threshold:
            print(f"[DEBUG] UEBA baseline officially learned for IP {ip}.")

        return alerts
