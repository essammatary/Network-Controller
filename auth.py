from flask import Flask, request, redirect, render_template, session
from functools import wraps
import hashlib

from models import User, db_session
from network_manager import network_manager

app = Flask(__name__)
app.secret_key = 'your-secret-key-here'  # غيّرها في الإنتاج

class Authenticator:
    def __init__(self, network_manager, db_session):
        self.nm = network_manager
        self.db = db_session
        
    def require_auth(self, f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session:
                return redirect('/login')
            return f(*args, **kwargs)
        return decorated_function
    
    def authenticate_user(self, username, password, mac_address):
        user = self.db.query(User).filter_by(username=username).first()
        if user and self._verify_hash(password, user.password_hash):
            if user.mac_address != mac_address and mac_address:
                user.mac_address = mac_address
            user.is_authorized = True
            self.db.commit()
            
            if mac_address:
                self.nm.allow_user(mac_address)
            return True
        return False
    
    def _verify_hash(self, password, hash_value):
        return hashlib.sha256(password.encode()).hexdigest() == hash_value

auth = Authenticator(network_manager, db_session)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        mac = request.args.get('mac', '')  # ممكن تجي من captive portal
        if auth.authenticate_user(
            request.form['username'],
            request.form['password'],
            mac
        ):
            session['user_id'] = request.form['username']
            return redirect('/success')
    return render_template('login.html')

@app.route('/success')
def success():
    if 'user_id' not in session:
        return redirect('/login')
    return "Login successful. Internet access granted."

@app.route('/admin/kick/<mac>', methods=['POST'])
@auth.require_auth
def kick_user_route(mac):
    network_manager.kick_user(mac)
    return {'status': 'success', 'message': f'User {mac} kicked'}
