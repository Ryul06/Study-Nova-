from flask import Flask, request, jsonify, render_template_string
from flask_cors import CORS
import sqlite3
import bcrypt
from datetime import date
import os
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
CORS(app)

DB_PATH = 'study_nova.db'

# ---------------- DB CONNECTION ----------------
def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")  # VERY IMPORTANT
    return conn

# ---------------- INIT DATABASE ----------------
def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            display_name TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            date TEXT NOT NULL,
            level TEXT DEFAULT 'General',
            subject TEXT DEFAULT 'General',
            topic TEXT DEFAULT 'General',
            priority TEXT DEFAULT 'normal',
            completed BOOLEAN DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    ''')

    # Add priority column if upgrading from older schema
    try:
        cursor.execute("ALTER TABLE tasks ADD COLUMN priority TEXT DEFAULT 'normal'")
    except sqlite3.OperationalError:
        pass  # Column already exists

    conn.commit()
    conn.close()

# ---------------- HOME ----------------
@app.route('/')
def index():
    with open('index.html', 'r') as f:
        return render_template_string(f.read())

# ---------------- AUTH ----------------
@app.route('/api/auth/register', methods=['POST'])
def register():
    try:
        data = request.json
        email = data.get('email')
        password = data.get('password')
        display_name = data.get('displayName', '').strip()

        if not email or not password or len(password) < 4:
            return jsonify({'error': 'Invalid credentials'}), 400

        conn = get_db_connection()

        existing = conn.execute(
            'SELECT id FROM users WHERE email = ?', (email,)
        ).fetchone()

        if existing:
            conn.close()
            return jsonify({'error': 'User already exists'}), 409

        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

        cursor = conn.execute(
            'INSERT INTO users (email, password_hash, display_name) VALUES (?, ?, ?)',
            (email, password_hash, display_name)
        )

        conn.commit()
        user_id = cursor.lastrowid
        conn.close()

        return jsonify({
            'success': True,
            'user': {
                'id': user_id,
                'email': email,
                'name': display_name or email
            }
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/auth/login', methods=['POST'])
def login():
    try:
        data = request.json
        email = data.get('email')
        password = data.get('password')

        conn = get_db_connection()
        user = conn.execute(
            'SELECT * FROM users WHERE email = ?', (email,)
        ).fetchone()
        conn.close()

        if user and bcrypt.checkpw(password.encode(), user['password_hash'].encode()):
            return jsonify({
                'success': True,
                'user': {
                    'id': user['id'],
                    'email': user['email'],
                    'name': user['display_name'] or user['email']
                }
            })

        return jsonify({'error': 'Invalid credentials'}), 401

    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ---------------- DELETE USER (IMPORTANT FEATURE) ----------------
@app.route('/api/auth/delete', methods=['DELETE'])
def delete_user():
    try:
        user_id = request.headers.get('X-User-ID')

        if not user_id:
            return jsonify({'error': 'User ID required'}), 401

        conn = get_db_connection()

        # This will ALSO delete tasks due to ON DELETE CASCADE
        conn.execute('DELETE FROM users WHERE id = ?', (user_id,))
        conn.commit()
        conn.close()

        return jsonify({'success': True, 'message': 'User and all data deleted'})

    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ---------------- TASKS ----------------
@app.route('/api/tasks', methods=['GET', 'POST', 'DELETE', 'PUT'])
def tasks():
    user_id = request.headers.get('X-User-ID')

    if not user_id:
        return jsonify({'error': 'User ID required'}), 401

    conn = get_db_connection()

    # ---- ADD TASK ----
    if request.method == 'POST':
        data = request.json

        cursor = conn.execute(
            '''INSERT INTO tasks (user_id, title, date, level, subject, topic, priority)
               VALUES (?, ?, ?, ?, ?, ?, ?)''',
            (
                user_id,
                data.get('title'),
                data.get('date'),
                data.get('level', 'General'),
                data.get('subject', 'General'),
                data.get('topic', 'General'),
                data.get('priority', 'normal')
            )
        )

        conn.commit()
        conn.close()

        return jsonify({'success': True})

    # ---- GET TASKS ----
    elif request.method == 'GET':
        tasks = conn.execute(
            'SELECT * FROM tasks WHERE user_id = ? ORDER BY date ASC',
            (user_id,)
        ).fetchall()

        conn.close()

        today = date.today().isoformat()
        output = []

        for t in tasks:
            stored_priority = t.get('priority') or t['priority']
            if stored_priority and stored_priority != 'normal':
                priority = stored_priority
            else:
                priority = "normal"
                if t['date'] < today:
                    priority = "critical"
                elif t['date'] == today:
                    priority = "high"
                elif t['date'] > today:
                    priority = "low"

            output.append({
                'id': t['id'],
                'title': t['title'],
                'date': t['date'],
                'level': t['level'],
                'subject': t['subject'],
                'topic': t['topic'],
                'completed': bool(t['completed']),
                'priority': priority
            })

        return jsonify({'tasks': output})

    # ---- DELETE TASK ----
    elif request.method == 'DELETE':
        task_id = request.json.get('id')

        conn.execute(
            'DELETE FROM tasks WHERE id = ? AND user_id = ?',
            (task_id, user_id)
        )

        conn.commit()
        conn.close()

        return jsonify({'success': True})

    # ---- UPDATE TASK (NEW FEATURE) ----
    elif request.method == 'PUT':
        data = request.json

        conn.execute(
            '''UPDATE tasks SET completed = ?
               WHERE id = ? AND user_id = ?''',
            (data.get('completed'), data.get('id'), user_id)
        )

        conn.commit()
        conn.close()

        return jsonify({'success': True})


# ---------------- RUN ----------------
if __name__ == '__main__':
    init_db()
    app.run(debug=True, port=5000)