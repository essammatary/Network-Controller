import threading
from models import User, ActivityLog, db_session
from network_manager import network_manager

class TrafficMonitor:
    def __init__(self, network_manager, db_session):
        self.nm = network_manager
        self.db = db_session
        self.running = False
        
    def start_monitoring(self):
        if self.running:
            return
        self.running = True
        thread = threading.Thread(target=self._monitor_loop)
        thread.daemon = True
        thread.start()
        
    def _monitor_loop(self):
        def log_callback(data):
            user = self.db.query(User).filter_by(
                ip_address=data['src_ip']
            ).first()
            if user:
                log = ActivityLog(
                    user_id=user.id,
                    url=data['url'],
                    domain=data['domain'],
                    timestamp=data['timestamp']
                )
                self.db.add(log)
                self.db.commit()
                
                if self._is_blocked_site(data['domain']):
                    self.nm.kick_user(user.mac_address)
        
        self.nm.monitor_traffic(log_callback)
    
    def _is_blocked_site(self, domain):
        blocked = ['malicious.com', 'torrents.com']
        return any(b in (domain or '').decode() if isinstance(domain, bytes) else domain for b in blocked)
    
    def get_user_history(self, user_id, limit=100):
        return self.db.query(ActivityLog)\
               .filter_by(user_id=user_id)\
               .order_by(ActivityLog.timestamp.desc())\
               .limit(limit).all()

# ممكن تستخدمه من main.py
