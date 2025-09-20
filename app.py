

from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = 'your_very_secure_key_here'

# Database configuration
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///site.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password = db.Column(db.String(100), nullable=False)
    role = db.Column(db.String(10), nullable=False)  # 'admin' or 'user'

# Create tables
with app.app_context():
    db.create_all()

# Home page
@app.route('/')
def index():
    return render_template('login.html')

# Admin Registration Flow
@app.route('/admin_register', methods=['GET', 'POST'])
def admin_register():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        if User.query.filter_by(username=username).first():
            flash('Admin username already exists', 'danger')
            return redirect(url_for('admin_register'))
        
        hashed_password = generate_password_hash(password)
        new_admin = User(
            username=username,
            password=hashed_password,
            role='admin'  # Explicitly set role to admin
        )
        db.session.add(new_admin)
        db.session.commit()
        flash('Admin registration successful! Please login', 'success')
        return redirect(url_for('admin_login'))  # Redirect to ADMIN login
    return render_template('admin_register.html')

# Admin Login Route
@app.route('/admin_login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        # Check if user exists and is an admin
        user = User.query.filter_by(username=username, role='admin').first()
        
        if user and check_password_hash(user.password, password):
            # Set session variables
            session['user_id'] = user.id
            session['username'] = user.username
            session['role'] = user.role
            
            # Flash success message
            flash('Login successful! Welcome back, Admin.', 'success')
            
            # Redirect to admin dashboard
            return redirect(url_for('admin_dashboard'))
        
        # If authentication fails
        flash('Invalid admin credentials. Please try again.', 'danger')
    
    return render_template('admin_login.html')

# Admin Dashboard Route
@app.route('/admin_dashboard')
def admin_dashboard():
    # Check if user is logged in and is an admin
    if 'user_id' not in session or session.get('role') != 'admin':
        flash('Please login as admin to access this page', 'warning')
        return redirect(url_for('admin_login'))
    
    # Render dashboard with username
    return render_template('admin_dashboard.html', 
                         username=session.get('username'))

# User Routes (Separate from admin flow)
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        if User.query.filter_by(username=username).first():
            flash('Username already exists', 'danger')
            return redirect(url_for('register'))
        
        hashed_password = generate_password_hash(password)
        new_user = User(username=username, password=hashed_password, role='user')
        db.session.add(new_user)
        db.session.commit()
        flash('Registration successful! Please login', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username, role='user').first()  # Only allow users
        
        if user and check_password_hash(user.password, password):
            session['user_id'] = user.id
            session['username'] = user.username
            session['role'] = user.role
            return redirect(url_for('user_dashboard'))
        flash('Invalid username or password', 'danger')
    return render_template('login.html')

@app.route('/user_dashboard')
def user_dashboard():
    if 'user_id' not in session or session.get('role') != 'user':
        flash('Please login first', 'warning')
        return redirect(url_for('login'))
    return render_template('user_dashboard.html', username=session.get('username'))

# Logout
@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out', 'info')
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True)