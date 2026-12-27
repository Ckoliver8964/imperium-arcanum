import os
import sqlite3
import secrets
from functools import wraps
from flask import Flask, render_template, request, jsonify, session
from flask_socketio import SocketIO, join_room, leave_room, emit
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max payload

socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading', max_http_buffer_size=16 * 1024 * 1024)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'imperium.db')

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            avatar TEXT DEFAULT '',
            is_admin INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS channels (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            category TEXT NOT NULL,
            description TEXT DEFAULT ''
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS announcements (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    default_channels = [
        ('總部大廳', '帝國議會', '公開加密討論區，請先與夥伴同步密鑰。'),
        ('密鑰議會', '帝國議會', '高機密情報交換頻道。'),
        ('文藝復興沙龍', '自由廣場', '哲學、密碼學與思想交流。'),
        ('暗影酒館', '自由廣場', '輕鬆閒聊與秘密聚會。')
    ]
    for name, cat, desc in default_channels:
        c.execute('INSERT OR IGNORE INTO channels (name, category, description) VALUES (?, ?, ?)', (name, cat, desc))
    
    c.execute('''
        INSERT OR IGNORE INTO announcements (id, title, content)
        VALUES (1, '帝國創世公告', '歡迎來到 Imperium Arcanum Liberum Utopicum Novi Saeculi。所有訊息皆於瀏覽器端進行 AES-256-GCM 加密，伺服器不留存任何對話紀錄。第一位註冊的成員將自動成為帝國作者（管理員），可隨時編輯此公告欄。')
    ''')
    conn.commit()
    conn.close()

init_db()

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': '請先登入'}), 401
        return f(*args, **kwargs)
    return decorated

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/me')
def get_me():
    if 'user_id' not in session:
        return jsonify({'authenticated': False})
    conn = get_db()
    user = conn.execute('SELECT id, username, avatar, is_admin FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    conn.close()
    if not user:
        session.clear()
        return jsonify({'authenticated': False})
    return jsonify({
        'authenticated': True,
        'user': {
            'id': user['id'],
            'username': user['username'],
            'avatar': user['avatar'],
            'is_admin': bool(user['is_admin'])
        }
    })

@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    avatar = data.get('avatar') or ''

    if len(username) < 2 or len(username) > 24:
        return jsonify({'error': '使用者名稱長度需為 2 至 24 字元'}), 400
    if len(password) < 6:
        return jsonify({'error': '密碼長度至少需要 6 個字元'}), 400

    conn = get_db()
    count = conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]
    is_admin = 1 if count == 0 else 0

    try:
        cur = conn.execute(
            'INSERT INTO users (username, password_hash, avatar, is_admin) VALUES (?, ?, ?, ?)',
            (username, generate_password_hash(password), avatar, is_admin)
        )
        conn.commit()
        user_id = cur.lastrowid
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'error': '此名稱已被使用，請換一個'}), 409

    conn.close()
    session['user_id'] = user_id
    return jsonify({
        'user': {
            'id': user_id,
            'username': username,
            'avatar': avatar,
            'is_admin': bool(is_admin)
        }
    })

@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    conn.close()

    if not user or not check_password_hash(user['password_hash'], password):
        return jsonify({'error': '帳號或密碼錯誤'}), 401

    session['user_id'] = user['id']
    return jsonify({
        'user': {
            'id': user['id'],
            'username': user['username'],
            'avatar': user['avatar'],
            'is_admin': bool(user['is_admin'])
        }
    })

@app.route('/api/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'ok': True})

@app.route('/api/avatar', methods=['POST'])
@login_required
def update_avatar():
    data = request.get_json() or {}
    avatar = data.get('avatar') or ''
    if len(avatar) > 500000:
        return jsonify({'error': '頭像檔案過大'}), 400
    conn = get_db()
    conn.execute('UPDATE users SET avatar = ? WHERE id = ?', (avatar, session['user_id']))
    conn.commit()
    conn.close()
    return jsonify({'ok': True, 'avatar': avatar})

@app.route('/api/channels', methods=['GET'])
def get_channels():
    conn = get_db()
    rows = conn.execute('SELECT id, name, category, description FROM channels ORDER BY category, id').fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route('/api/channels', methods=['POST'])
@login_required
def create_channel():
    conn = get_db()
    user = conn.execute('SELECT is_admin FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    if not user or not user['is_admin']:
        conn.close()
        return jsonify({'error': '僅作者（管理員）可新增頻道'}), 403
    data = request.get_json() or {}
    name = (data.get('name') or '').strip()
    category = (data.get('category') or '自訂頻道').strip()
    description = (data.get('description') or '').strip()
    if not name:
        conn.close()
        return jsonify({'error': '頻道名稱不可為空'}), 400
    try:
        conn.execute('INSERT INTO channels (name, category, description) VALUES (?, ?, ?)', (name, category, description))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'error': '頻道名稱已存在'}), 409
    conn.close()
    return jsonify({'ok': True})

@app.route('/api/announcement', methods=['GET'])
def get_announcement():
    conn = get_db()
    row = conn.execute('SELECT title, content, updated_at FROM announcements WHERE id = 1').fetchone()
    conn.close()
    return jsonify(dict(row))

@app.route('/api/announcement', methods=['POST'])
@login_required
def update_announcement():
    conn = get_db()
    user = conn.execute('SELECT is_admin FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    if not user or not user['is_admin']:
        conn.close()
        return jsonify({'error': '僅作者（管理員）可編輯公告欄'}), 403
    data = request.get_json() or {}
    title = (data.get('title') or '').strip()
    content = (data.get('content') or '').strip()
    if not title or not content:
        conn.close()
        return jsonify({'error': '標題與內容不可為空'}), 400
    conn.execute(
        'UPDATE announcements SET title = ?, content = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1',
        (title, content)
    )
    conn.commit()
    conn.close()
    socketio.emit('announcement_updated', {'title': title, 'content': content})
    return jsonify({'ok': True})

@socketio.on('join_channel')
def on_join(data):
    room = str(data.get('room', ''))
    if room:
        join_room(room)

@socketio.on('leave_channel')
def on_leave(data):
    room = str(data.get('room', ''))
    if room:
        leave_room(room)

@socketio.on('encrypted_message')
def on_encrypted_message(data):
    room = str(data.get('room', ''))
    if not room:
        return
    emit('encrypted_message', {
        'sender': data.get('sender', '匿名'),
        'avatar': data.get('avatar', ''),
        'ciphertext': data.get('ciphertext'),
        'iv': data.get('iv'),
        'msg_type': data.get('msg_type', 'text'),
        'ttl': data.get('ttl', 30)
    }, room=room)

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    socketio.run(app, host='0.0.0.0', port=port)
