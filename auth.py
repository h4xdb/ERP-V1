from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import check_password_hash, generate_password_hash
from models import Admin
from app import app, db

auth = Blueprint('auth', __name__, url_prefix='/auth')

@auth.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        admin = Admin.query.filter_by(username=username).first()
        
        if admin and check_password_hash(admin.password_hash, password):
            login_user(admin)
            next_page = request.args.get('next')
            return redirect(next_page) if next_page else redirect(url_for('main.dashboard'))
        else:
            flash('Invalid username or password', 'error')
    
    return render_template('login.html')

@auth.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out', 'info')
    return redirect(url_for('auth.login'))

@auth.route('/manage-users')
@login_required
def manage_users():
    users = Admin.query.all()
    return render_template('manage_users.html', users=users)

@auth.route('/add-user', methods=['POST'])
@login_required
def add_user():
    username = request.form['username']
    password = request.form['password']
    confirm_password = request.form['confirm_password']
    
    # Basic validation
    if not username or not password:
        flash('Username and password are required', 'error')
        return redirect(url_for('auth.manage_users'))
    
    if password != confirm_password:
        flash('Passwords do not match', 'error')
        return redirect(url_for('auth.manage_users'))
    
    if len(password) < 6:
        flash('Password must be at least 6 characters long', 'error')
        return redirect(url_for('auth.manage_users'))
    
    # Check if username already exists
    existing_user = Admin.query.filter_by(username=username).first()
    if existing_user:
        flash('Username already exists', 'error')
        return redirect(url_for('auth.manage_users'))
    
    # Create new user
    password_hash = generate_password_hash(password)
    new_user = Admin(username=username, password_hash=password_hash)
    
    db.session.add(new_user)
    db.session.commit()
    
    flash(f'User "{username}" created successfully', 'success')
    return redirect(url_for('auth.manage_users'))

@auth.route('/delete-user/<int:id>')
@login_required
def delete_user(id):
    user = Admin.query.get_or_404(id)
    
    # Prevent deleting the current user
    if user.id == current_user.id:
        flash('Cannot delete your own account', 'error')
        return redirect(url_for('auth.manage_users'))
    
    # Prevent deleting the last admin user
    total_users = Admin.query.count()
    if total_users <= 1:
        flash('Cannot delete the last admin user', 'error')
        return redirect(url_for('auth.manage_users'))
    
    username = user.username
    db.session.delete(user)
    db.session.commit()
    
    flash(f'User "{username}" deleted successfully', 'success')
    return redirect(url_for('auth.manage_users'))

@auth.route('/reset-password/<int:id>', methods=['POST'])
@login_required
def reset_password(id):
    user = Admin.query.get_or_404(id)
    new_password = request.form['new_password']
    confirm_password = request.form['confirm_password']
    
    if new_password != confirm_password:
        flash('Passwords do not match', 'error')
        return redirect(url_for('auth.manage_users'))
    
    if len(new_password) < 6:
        flash('Password must be at least 6 characters long', 'error')
        return redirect(url_for('auth.manage_users'))
    
    user.password_hash = generate_password_hash(new_password)
    db.session.commit()
    
    flash(f'Password reset successfully for user "{user.username}"', 'success')
    return redirect(url_for('auth.manage_users'))

# Note: Blueprint registration moved to app.py
