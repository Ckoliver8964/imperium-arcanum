import os
import sqlite3
import secrets
from functools import wraps
from flask import Flask, render_template, request, jsonify, session
from flask_socketio import SocketIO, join_room, leave_room, emit
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024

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
            public_key TEXT DEFAULT '',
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
    c.execute('''
        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            image TEXT DEFAULT '',
            likes INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS friends (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            requester_id INTEGER NOT NULL,
            addressee_id INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(requester_id, addressee_id)
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS mails (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            recipient_id INTEGER NOT NULL,
            subject_cipher TEXT NOT NULL,
            subject_iv TEXT NOT NULL,
            body_cipher TEXT NOT NULL,
            body_iv TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(sender_id) REFERENCES users(id),
            FOREIGN KEY(recipient_id) REFERENCES users(id)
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
        VALUES (1, '帝國創世公告 (Phase 3)', 'Phase 3 已上線：全面優化直立式簡潔對話視窗，並正式啟用 WebRTC 點對點加密語音與視訊通話（DTLS-SRTP 保護，不經過伺服器留存）！')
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
    user = conn.execute('SELECT id, username, avatar, public_key, is_admin FROM users WHERE id = ?', (session['user_id'],)).fetchone()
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
            'public_key': user['public_key'],
            'is_admin': bool(user['is_admin'])
        }
    })

@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    public_key = data.get('public_key') or ''

    if len(username) < 2 or len(username) > 24:
        return jsonify({'error': '使用者名稱長度需為 2 至 24 字元'}), 400
    if len(password) < 6:
        return jsonify({'error': '密碼長度至少需要 6 個字元'}), 400

    conn = get_db()
    count = conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]
    is_admin = 1 if count == 0 else 0

    try:
        cur = conn.execute(
            'INSERT INTO users (username, password_hash, public_key, is_admin) VALUES (?, ?, ?, ?)',
            (username, generate_password_hash(password), public_key, is_admin)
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
            'avatar': '',
            'public_key': public_key,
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
            'public_key': user['public_key'],
            'is_admin': bool(user['is_admin'])
        }
    })

@app.route('/api/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'ok': True})

@app.route('/api/public_key', methods=['POST'])
@login_required
def update_public_key():
    data = request.get_json() or {}
    public_key = data.get('public_key') or ''
    if not public_key:
        return jsonify({'error': '缺少公鑰'}), 400
    conn = get_db()
    conn.execute('UPDATE users SET public_key = ? WHERE id = ?', (public_key, session['user_id']))
    conn.commit()
    conn.close()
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

# --- Channels & Announcement ---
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

# --- X-Style Plaza Feed ---
@app.route('/api/posts', methods=['GET'])
@login_required
def get_posts():
    conn = get_db()
    rows = conn.execute('''
        SELECT p.id, p.content, p.image, p.likes, p.created_at, p.user_id,
               u.username, u.avatar, u.is_admin
        FROM posts p
        JOIN users u ON p.user_id = u.id
        ORDER BY p.id DESC LIMIT 50
    ''').fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route('/api/posts', methods=['POST'])
@login_required
def create_post():
    data = request.get_json() or {}
    content = (data.get('content') or '').strip()
    image = data.get('image') or ''
    if not content and not image:
        return jsonify({'error': '內容或圖片不可皆為空'}), 400
    if len(image) > 1500000:
        return jsonify({'error': '圖片過大'}), 400
    conn = get_db()
    conn.execute('INSERT INTO posts (user_id, content, image) VALUES (?, ?, ?)', (session['user_id'], content, image))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})

@app.route('/api/posts/<int:post_id>/like', methods=['POST'])
@login_required
def like_post(post_id):
    conn = get_db()
    conn.execute('UPDATE posts SET likes = likes + 1 WHERE id = ?', (post_id,))
    conn.commit()
    row = conn.execute('SELECT likes FROM posts WHERE id = ?', (post_id,)).fetchone()
    conn.close()
    return jsonify({'likes': row['likes'] if row else 0})

@app.route('/api/posts/<int:post_id>', methods=['DELETE'])
@login_required
def delete_post(post_id):
    conn = get_db()
    me = conn.execute('SELECT is_admin FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    post = conn.execute('SELECT user_id FROM posts WHERE id = ?', (post_id,)).fetchone()
    if not post:
        conn.close()
        return jsonify({'error': '找不到貼文'}), 404
    if post['user_id'] != session['user_id'] and not (me and me['is_admin']):
        conn.close()
        return jsonify({'error': '無權限刪除此貼文'}), 403
    conn.execute('DELETE FROM posts WHERE id = ?', (post_id,))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})

# --- Friends & ECDH Public Keys ---
@app.route('/api/friends', methods=['GET'])
@login_required
def get_friends():
    uid = session['user_id']
    conn = get_db()
    accepted = conn.execute('''
        SELECT u.id, u.username, u.avatar, u.public_key, u.is_admin
        FROM friends f
        JOIN users u ON (CASE WHEN f.requester_id = ? THEN f.addressee_id ELSE f.requester_id END) = u.id
        WHERE (f.requester_id = ? OR f.addressee_id = ?) AND f.status = 'accepted'
    ''', (uid, uid, uid)).fetchall()

    pending = conn.execute('''
        SELECT f.id as req_id, u.id, u.username, u.avatar
        FROM friends f
        JOIN users u ON f.requester_id = u.id
        WHERE f.addressee_id = ? AND f.status = 'pending'
    ''', (uid,)).fetchall()
    conn.close()
    return jsonify({
        'friends': [dict(r) for r in accepted],
        'pending': [dict(r) for r in pending]
    })

@app.route('/api/friends/request', methods=['POST'])
@login_required
def request_friend():
    data = request.get_json() or {}
    target_name = (data.get('username') or '').strip()
    uid = session['user_id']
    conn = get_db()
    target = conn.execute('SELECT id FROM users WHERE username = ?', (target_name,)).fetchone()
    if not target:
        conn.close()
        return jsonify({'error': '找不到此使用者'}), 404
    if target['id'] == uid:
        conn.close()
        return jsonify({'error': '不能加自己為好友'}), 400
    exists = conn.execute('''
        SELECT id, status FROM friends
        WHERE (requester_id = ? AND addressee_id = ?) OR (requester_id = ? AND addressee_id = ?)
    ''', (uid, target['id'], target['id'], uid)).fetchone()
    if exists:
        conn.close()
        return jsonify({'error': '你們已經是好友或已送出邀請'}), 409
    conn.execute('INSERT INTO friends (requester_id, addressee_id, status) VALUES (?, ?, "pending")', (uid, target['id']))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})

@app.route('/api/friends/respond', methods=['POST'])
@login_required
def respond_friend():
    data = request.get_json() or {}
    req_id = data.get('req_id')
    action = data.get('action')
    conn = get_db()
    if action == 'accept':
        conn.execute('UPDATE friends SET status = "accepted" WHERE id = ? AND addressee_id = ?', (req_id, session['user_id']))
    else:
        conn.execute('DELETE FROM friends WHERE id = ? AND addressee_id = ?', (req_id, session['user_id']))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})

# --- Internal E2EE Mail ---
@app.route('/api/users/lookup/<username>', methods=['GET'])
@login_required
def lookup_user(username):
    conn = get_db()
    u = conn.execute('SELECT id, username, public_key FROM users WHERE username = ?', (username,)).fetchone()
    conn.close()
    if not u:
        return jsonify({'error': '找不到此收件人'}), 404
    if not u['public_key']:
        return jsonify({'error': '該使用者尚未產生 ECDH 公鑰，請對方重新登入一次'}), 400
    return jsonify(dict(u))

@app.route('/api/mail', methods=['GET'])
@login_required
def get_mails():
    uid = session['user_id']
    conn = get_db()
    inbox = conn.execute('''
        SELECT m.*, u.username as peer_name, u.public_key as peer_public_key
        FROM mails m JOIN users u ON m.sender_id = u.id
        WHERE m.recipient_id = ? ORDER BY m.id DESC LIMIT 50
    ''', (uid,)).fetchall()
    sent = conn.execute('''
        SELECT m.*, u.username as peer_name, u.public_key as peer_public_key
        FROM mails m JOIN users u ON m.recipient_id = u.id
        WHERE m.sender_id = ? ORDER BY m.id DESC LIMIT 50
    ''', (uid,)).fetchall()
    conn.close()
    return jsonify({
        'inbox': [dict(r) for r in inbox],
        'sent': [dict(r) for r in sent]
    })

@app.route('/api/mail', methods=['POST'])
@login_required
def send_mail():
    data = request.get_json() or {}
    recipient_id = data.get('recipient_id')
    conn = get_db()
    conn.execute('''
        INSERT INTO mails (sender_id, recipient_id, subject_cipher, subject_iv, body_cipher, body_iv)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (
        session['user_id'], recipient_id,
        data.get('subject_cipher'), data.get('subject_iv'),
        data.get('body_cipher'), data.get('body_iv')
    ))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})

# --- Socket.IO Blind Relay & WebRTC Signaling ---
@socketio.on('register_user_socket')
def on_register_user(data):
    username = (data.get('username') or '').strip()
    if username:
        join_room(f'user_{username}')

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
        'room': room,
        'sender': data.get('sender', '匿名'),
        'avatar': data.get('avatar', ''),
        'ciphertext': data.get('ciphertext'),
        'iv': data.get('iv'),
        'msg_type': data.get('msg_type', 'text'),
        'ttl': data.get('ttl', 30),
        'is_dm': bool(data.get('is_dm', False))
    }, room=room)

# WebRTC Signaling (P2P Voice / Video)
@socketio.on('webrtc_offer')
def on_webrtc_offer(data):
    target = data.get('target')
    if target:
        emit('webrtc_offer', {
            'caller': data.get('caller'),
            'call_type': data.get('call_type', 'video'),
            'offer': data.get('offer')
        }, room=f'user_{target}')

@socketio.on('webrtc_answer')
def on_webrtc_answer(data):
    target = data.get('target')
    if target:
        emit('webrtc_answer', {
            'callee': data.get('callee'),
            'answer': data.get('answer')
        }, room=f'user_{target}')

@socketio.on('webrtc_ice')
def on_webrtc_ice(data):
    target = data.get('target')
    if target:
        emit('webrtc_ice', {
            'sender': data.get('sender'),
            'candidate': data.get('candidate')
        }, room=f'user_{target}')

@socketio.on('webrtc_hangup')
def on_webrtc_hangup(data):
    target = data.get('target')
    if target:
        emit('webrtc_hangup', {
            'sender': data.get('sender')
        }, room=f'user_{target}')

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    socketio.run(app, host='0.0.0.0', port=port)
