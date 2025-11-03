from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, session
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
import secrets
import os
import time

app = Flask(__name__)

# Konfigurasi
app.config['SECRET_KEY'] = 'tugasku-secret-key-2025'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///tugasku.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# --- Model Database (Sama seperti sebelumnya) ---
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    name = db.Column(db.String(100), nullable=False, default='Pengguna')
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    password_history = db.relationship('PasswordHistory', backref='user', lazy=True, cascade='all, delete-orphan')
    reset_tokens = db.relationship('PasswordResetToken', backref='user', lazy=True, cascade='all, delete-orphan')

class PasswordHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class PasswordResetToken(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    token = db.Column(db.String(100), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    attempts = db.Column(db.Integer, default=0)
    is_used = db.Column(db.Boolean, default=False)
    created_at_timestamp = db.Column(db.Integer, default=lambda: int(time.time()))

# --- Fungsi Helper (Sama seperti sebelumnya) ---
def generate_reset_token():
    return secrets.token_urlsafe(32)

def is_token_expired(token_record):
    current_time = datetime.utcnow()
    is_expired = current_time > token_record.expires_at
    
    if is_expired:
        print(f"🔴 Token expired: {token_record.token}")
    else:
        time_remaining = (token_record.expires_at - current_time).total_seconds()
        print(f"🟢 Token valid: {time_remaining:.0f} seconds remaining")
    
    return is_expired

def get_last_three_passwords(user_id):
    return PasswordHistory.query.filter_by(user_id=user_id)\
        .order_by(PasswordHistory.created_at.desc())\
        .limit(3)\
        .all()

def is_password_in_history(user_id, new_password):
    last_passwords = get_last_three_passwords(user_id)
    for old_password in last_passwords:
        if check_password_hash(old_password.password_hash, new_password):
            return True
    return False

def add_password_to_history(user_id, password_hash):
    new_history = PasswordHistory(
        user_id=user_id,
        password_hash=password_hash
    )
    db.session.add(new_history)
    
    histories = PasswordHistory.query.filter_by(user_id=user_id)\
        .order_by(PasswordHistory.created_at.desc())\
        .offset(5)\
        .all()
    
    for history in histories:
        db.session.delete(history)

def cleanup_expired_tokens():
    expired_tokens = PasswordResetToken.query.filter(
        PasswordResetToken.expires_at < datetime.utcnow()
    ).all()
    
    for token in expired_tokens:
        db.session.delete(token)
    
    if expired_tokens:
        db.session.commit()
        print(f"🧹 Cleaned up {len(expired_tokens)} expired tokens")

# --- Routes ---

@app.route('/')
def home():
    if 'user_id' in session:
        # Jika user sudah login, arahkan ke dashboard
        return redirect(url_for('dashboard'))
    # Jika belum, tampilkan landing page
    return render_template('home.html')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        # Jika belum login, paksa ke halaman login
        flash('Anda harus login untuk mengakses halaman ini.', 'error')
        return redirect(url_for('login'))
    
    # Tampilkan dashboard untuk user yang sudah login
    return render_template('dashboard.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        
        user = User.query.filter_by(email=email, is_active=True).first()
        
        if user and check_password_hash(user.password_hash, password):
            session['user_id'] = user.id
            session['user_email'] = user.email
            session['user_name'] = user.name
            flash(f'Login berhasil! Selamat datang kembali, {user.name}.', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Email atau password salah!', 'error')
    
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        name = request.form.get('name')
        email = request.form.get('email')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        
        if password != confirm_password:
            flash('Password konfirmasi tidak cocok!', 'error')
            return render_template('register.html')
        
        existing_user = User.query.filter_by(email=email).first()
        if existing_user:
            flash('Email sudah terdaftar!', 'error')
            return render_template('register.html')
        
        new_user = User(
            name=name,
            email=email,
            password_hash=generate_password_hash(password)
        )
        
        db.session.add(new_user)
        db.session.commit()
        
        add_password_to_history(new_user.id, new_user.password_hash)
        
        flash('Registrasi berhasil! Silakan login.', 'success')
        return redirect(url_for('login'))
    
    return render_template('register.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Anda telah logout.', 'info')
    return redirect(url_for('home'))

# --- Rute Reset Password (Sama seperti sebelumnya) ---

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    cleanup_expired_tokens()
    
    reset_link = None
    user_email = None
    
    if request.method == 'POST':
        email = request.form.get('email')
        user = User.query.filter_by(email=email, is_active=True).first()
        
        if user:
            old_tokens = PasswordResetToken.query.filter_by(user_id=user.id).all()
            for token in old_tokens:
                db.session.delete(token)
            
            token = generate_reset_token()
            expires_at = datetime.utcnow() + timedelta(minutes=10) # Tetap 10 menit
            
            reset_token = PasswordResetToken(
                user_id=user.id,
                token=token,
                expires_at=expires_at
            )
            
            db.session.add(reset_token)
            db.session.commit()
            
            reset_link = url_for('reset_password', token=token, _external=True)
            user_email = user.email
            
            print(f"✅ Reset link created for {user.email}")
            print(f"   Link: {reset_link}")
            
            flash('Link reset password berhasil dibuat!', 'success')
        else:
            flash('Email tidak ditemukan.', 'error')
        
        return render_template('forgot_password.html', reset_link=reset_link, email=user_email)
    
    return render_template('forgot_password.html', reset_link=None, email=None)

@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    cleanup_expired_tokens()
    
    token_record = PasswordResetToken.query.filter_by(token=token, is_used=False).first()
    
    if not token_record:
        flash('Token tidak valid atau sudah digunakan.', 'error')
        return redirect(url_for('forgot_password'))
    
    if is_token_expired(token_record):
        db.session.delete(token_record)
        db.session.commit()
        flash('Token sudah kadaluarsa. Silakan minta reset password lagi.', 'error')
        return redirect(url_for('forgot_password'))
    
    if token_record.attempts >= 3:
        db.session.delete(token_record)
        db.session.commit()
        flash('Token sudah tidak valid karena terlalu banyak percobaan salah.', 'error')
        return redirect(url_for('forgot_password'))
    
    if request.method == 'POST':
        new_password = request.form.get('new_password')
        confirm_password = request.form.get('confirm_password')
        
        if len(new_password) < 6:
            flash('Password minimal 6 karakter.', 'error')
            token_record.attempts += 1
            db.session.commit()
            return render_template('reset_password.html', token=token)
        
        if new_password != confirm_password:
            flash('Password konfirmasi tidak cocok.', 'error')
            token_record.attempts += 1
            db.session.commit()
            return render_template('reset_password.html', token=token)
        
        if is_password_in_history(token_record.user_id, new_password):
            flash('Password baru tidak boleh sama dengan 3 password sebelumnya.', 'error')
            token_record.attempts += 1
            db.session.commit()
            return render_template('reset_password.html', token=token)
        
        user = User.query.get(token_record.user_id)
        new_password_hash = generate_password_hash(new_password)
        user.password_hash = new_password_hash
        
        add_password_to_history(user.id, new_password_hash)
        token_record.is_used = True
        db.session.commit()
        
        flash('Password berhasil direset. Silakan login dengan password baru.', 'success')
        return redirect(url_for('login'))
    
    return render_template('reset_password.html', token=token)

# --- Debug APIs (Sama seperti sebelumnya) ---

@app.route('/api/check-token/<token>')
def check_token(token):
    cleanup_expired_tokens()
    token_record = PasswordResetToken.query.filter_by(token=token, is_used=False).first()
    if not token_record:
        return jsonify({'valid': False, 'message': 'Token tidak valid'})
    
    current_time = datetime.utcnow()
    is_expired = current_time > token_record.expires_at
    time_remaining = (token_record.expires_at - current_time).total_seconds() if not is_expired else 0
    
    return jsonify({
        'valid': not is_expired,
        'expired': is_expired,
        'time_remaining': round(time_remaining / 60, 1),
        'user_email': token_record.user.email
    })

@app.route('/api/debug-tokens')
def debug_tokens():
    cleanup_expired_tokens()
    tokens = PasswordResetToken.query.filter_by(is_used=False).all()
    result = []
    
    for token in tokens:
        current_time = datetime.utcnow()
        is_expired = current_time > token.expires_at
        time_remaining = (token.expires_at - current_time).total_seconds() if not is_expired else 0
        
        result.append({
            'token': token.token,
            'user_email': token.user.email,
            'expires_at': token.expires_at.isoformat(),
            'is_expired': is_expired,
            'time_remaining_minutes': round(time_remaining / 60, 1)
        })
    
    return jsonify({'active_tokens': len(result), 'tokens': result})


if __name__ == '__main__':
    with app.app_context():
        db.drop_all()
        db.create_all()
    
    print("=" * 60)
    print("✅ TugasKu - Task Manager System")
    print("=" * 60)
    print("🌐 URL Penting:")
    print("   • Home: http://127.0.0.1:5000/")
    print("   • Lupa Password: http://127.0.0.1:5000/forgot-password")
    print("   • Debug Tokens: http://127.0.0.1:5000/api/debug-tokens")
    print("=" * 60)
    print("✅ Fitur: Link reset password muncul di halaman web")
    print("=" * 60)
    
app.run(debug=True, port=5001)