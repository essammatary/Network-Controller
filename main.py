from auth import app
from monitor import TrafficMonitor
from network_manager import network_manager
from models import db_session

monitor = TrafficMonitor(network_manager, db_session)
monitor.start_monitoring()

if __name__ == "__main__":
    # في الإنتاج خليه على 0.0.0.0:80 مع root أو عبر reverse proxy
    app.run(host="0.0.0.0", port=80, debug=True)
