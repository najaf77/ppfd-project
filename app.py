from flask import Flask, render_template, request, redirect, url_for, flash
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os

app = Flask(__name__)
app.secret_key = 'your_secret_key_here' 
DB_FILE = 'users.db'

# Helper function to initialize the database
def init_db():
    # Connect to the database (this creates the file if it doesn't exist)
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    # Create the users table. 'username' is set to UNIQUE so we can't have duplicates.
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email TEXT NOT NULL,
            full_name TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

# Run the database initialization when the app starts
init_db()

# Helper function to get a database connection
def get_db_connection():
    conn = sqlite3.connect(DB_FILE)
    # This allows us to access columns by name (e.g., user['username'])
    conn.row_factory = sqlite3.Row 
    return conn

@app.route('/')
def home():
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        full_name = request.form.get('full_name')
        email = request.form.get('email')
        username = request.form.get('username')
        password = request.form.get('password')
        
        # Security Upgrade: Hash the password!
        hashed_password = generate_password_hash(password)
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        try:
            # Insert the new user into the database
            cursor.execute('''
                INSERT INTO users (username, password, email, full_name)
                VALUES (?, ?, ?, ?)
            ''', (username, hashed_password, email, full_name))
            conn.commit()
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('login'))
            
        except sqlite3.IntegrityError:
            # This triggers automatically if the username already exists due to our UNIQUE constraint
            flash('Username already exists. Please choose a different one.', 'error')
            
        finally:
            conn.close()
            
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        conn.close()
        
        # Validation: Check if user exists AND the hashed password matches
        if user and check_password_hash(user['password'], password):
            flash(f"Welcome back, {user['full_name']}! You have successfully logged in.", 'success')
        else:
            flash('Invalid username or password. Please try again.', 'error')
            
    return render_template('login.html')

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)
