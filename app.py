import os
import json
import time
import sqlite3
import secrets
import smtplib
import urllib.request
import urllib.error
from email.mime.text import MIMEText
from email.header import Header
from functools import wraps
from flask import Flask, render_template, request, jsonify, session
from flask_socketio import SocketIO, join_room, leave_room, emit
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024

socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading', max_http_buffer_size=16 * 1024 * 1024)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'imperium.db')

# Admin Gmail 2FA Configuration (overridable via Render Environment Variables)
ADMIN_EMAIL = os.environ.get('ADMIN_EMAIL', 'oilver1010913@gmail.com').strip().lower()
OTP_EXPIRE_SECONDS = 300
OTP_COOLDOWN_SECONDS = 30
OTP_MAX_ATTEMPTS = 5

# In-memory OTP store: key -> {code, expires_at, sent_at, attempts, user_id, purpose}
otp_store = {}


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            avatar TEXT DEFAULT '',
            public_key TEXT DEFAULT '',
            is_admin INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS channels (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            category TEXT NOT NULL,
            description TEXT DEFAULT ''
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS announcements (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            image TEXT DEFAULT '',
            likes INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS friends (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            requester_id INTEGER NOT NULL,
            addressee_id INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(requester_id, addressee_id)
        )
    """)
    c.execute("""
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
    """)
    default_channels = [
        ('總部大廳', '帝國議會', '公開加密討論區，請先與夥伴同步密鑰。'),
        ('密鑰議會', '帝國議會', '高機密情報交換頻道。'),
        ('文藝復興沙龍', '自由廣場', '哲學、密碼學與思想交流。'),
        ('暗影酒館', '自由廣場', '輕鬆閒聊與秘密聚會。')
    ]
    for name, cat, desc in default_channels:
        c.execute('INSERT OR IGNORE INTO channels (name, category, description) VALUES (?, ?, ?)', (name, cat, desc))

    c.execute("""
        INSERT OR IGNORE INTO announcements (id, title, content)
        VALUES (1, '帝國創世公告 (Phase 4)', '歡迎來到 Imperium Arcanum。Phase 4 升級：支援訊息「0 秒永久保留（不自毀）」、管理員專屬成員名單，以及 Gmail 雙重驗證（2FA）鎖定作者權限！')
    """)
    conn.commit()
    conn.close()


init_db()


def send_2fa_email(to_email, code, action_label):
    """Send 6-digit OTP email via Resend HTTPS API (Render Free friendly), Webhook, or SMTP."""
    subject = f"[Imperium Arcanum] 作者雙重驗證碼：{code}"
    html_body = (
        '<div style="background:#100E0C;color:#EAE0D5;padding:28px;font-family:Georgia,serif;'
        'border:1px solid #C5A059;border-radius:10px;max-width:480px;margin:auto;">'
        '<h2 style="color:#E5C17B;text-align:center;margin-top:0;">♛ IMPERIUM ARCANUM</h2>'
        '<p style="color:#9E8F7E;text-align:center;font-size:13px;">Quis custodiet ipsos custodes?</p>'
        '<hr style="border:none;border-top:1px solid rgba(197,160,89,0.3);margin:18px 0;" />'
        f'<p style="font-size:15px;">你正在進行：<strong>{action_label}</strong></p>'
        '<p style="font-size:14px;">請於 5 分鐘內輸入以下 6 位數一次性驗證碼：</p>'
        '<div style="background:#211B16;border:1px solid #C5A059;border-radius:8px;padding:16px;'
        'text-align:center;font-size:32px;letter-spacing:8px;color:#E5C17B;font-weight:bold;margin:18px 0;">'
        f'{code}'
        '</div>'
        '<p style="font-size:12px;color:#9E8F7E;">若這不是你的操作，請忽略此信件，對方無法通過雙重驗證。</p>'
        '</div>'
    )
    text_body = f"Imperium Arcanum 作者雙重驗證碼（{action_label}）：{code}，5 分鐘內有效。"

    # 1) Resend HTTP API (Recommended for Render Free Tier since SMTP ports 25/465/587 are blocked)
    resend_key = os.environ.get('RESEND_API_KEY', '').strip()
    if resend_key:
        from_addr = os.environ.get('RESEND_FROM', 'Imperium Arcanum <onboarding@resend.dev>').strip()
        payload = json.dumps({
            'from': from_addr,
            'to': [to_email],
            'subject': subject,
            'html': html_body,
            'text': text_body
        }).encode('utf-8')
        req = urllib.request.Request(
            'https://api.resend.com/emails',
            data=payload,
            headers={
                'Authorization': f'Bearer {resend_key}',
                'Content-Type': 'application/json',
                'User-Agent': 'ImperiumArcanum/4.0'
            },
            method='POST'
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                if 200 <= resp.status < 300:
                    return True, None
                return False, f'Resend 回傳狀態碼 {resp.status}'
        except urllib.error.HTTPError as e:
            err_body = e.read().decode('utf-8', errors='ignore')
            return False, f'寄信失敗 (Resend HTTP {e.code})：{err_body[:160]}'
        except Exception as e:
            return False, f'寄信連線失敗：{str(e)}'

    # 2) Optional Google Apps Script HTTPS Webhook
    webhook_url = os.environ.get('MAIL_WEBHOOK_URL', '').strip()
    if webhook_url:
        payload = json.dumps({
            'to': to_email,
            'subject': subject,
            'body': text_body,
            'html': html_body,
            'code': code,
            'secret': os.environ.get('MAIL_WEBHOOK_SECRET', '')
        }).encode('utf-8')
        req = urllib.request.Request(
            webhook_url,
            data=payload,
            headers={'Content-Type': 'application/json', 'User-Agent': 'ImperiumArcanum/4.0'},
            method='POST'
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                if 200 <= resp.status < 400:
                    return True, None
                return False, f'Webhook 回傳狀態碼 {resp.status}'
        except Exception as e:
            return False, f'Webhook 寄信失敗：{str(e)}'

    # 3) Standard Gmail SMTP (works locally or on paid Render plans)
    smtp_email = os.environ.get('SMTP_EMAIL', '').strip()
    smtp_pass = os.environ.get('SMTP_APP_PASSWORD', '').strip()
    if smtp_email and smtp_pass:
        try:
            msg = MIMEText(html_body, 'html', 'utf-8')
            msg['Subject'] = Header(subject, 'utf-8')
            msg['From'] = smtp_email
            msg['To'] = to_email
            with smtplib.SMTP_SSL('smtp.gmail.com', 465, timeout=12) as server:
                server.login(smtp_email, smtp_pass)
                server.sendmail(smtp_email, [to_email], msg.as_string())
            return True, None
        except Exception as e:
            return False, f'SMTP 寄信失敗（提醒：Render 免費方案封鎖 SMTP 埠號，建議改用 RESEND_API_KEY）：{str(e)}'

    return False, '尚未在 Render Environment 設定寄信金鑰（請新增 RESEND_API_KEY 或 MAIL_WEBHOOK_URL）'


def issue_otp(store_key, user_id, purpose, action_label):
    now = time.time()
    existing = otp_store.get(store_key)
    if existing and (now - existing['sent_at']) < OTP_COOLDOWN_SECONDS:
        wait = int(OTP_COOLDOWN_SECONDS - (now - existing['sent_at'])) + 1
        return False, f'請等待 {wait} 秒後再重新寄送驗證碼'

    code = f"{secrets.randbelow(1000000):06d}"
    ok, err = send_2fa_email(ADMIN_EMAIL, code, action_label)
    if not ok:
        return False, err

    otp_store[store_key] = {
        'code': code,
        'expires_at': now + OTP_EXPIRE_SECONDS,
        'sent_at': now,
        'attempts': 0,
        'user_id': user_id,
        'purpose': purpose
    }
    return True, None


def verify_otp(store_key, user_id, purpose, submitted_code):
    record = otp_store.get(store_key)
    if not record or record['user_id'] != user_id or record['purpose'] != purpose:
        return False, '驗證碼不存在或已失效，請重新發送'
    if time.time() > record['expires_at']:
        otp_store.pop(store_key, None)
        return False, '驗證碼已過期，請重新發送'
    if record['attempts'] >= OTP_MAX_ATTEMPTS:
        otp_store.pop(store_key, None)
        return False, '錯誤次數過多，驗證碼已作廢，請重新發送'

    record['attempts'] += 1
    if secrets.compare_digest(record['code'], (submitted_code or '').strip()):
        otp_store.pop(store_key, None)
        return True, None

    left = OTP_MAX_ATTEMPTS - record['attempts']
    if left <= 0:
        otp_store.pop(store_key, None)
        return False, '驗證碼錯誤次數達上限，請重新發送'
    return False, f'驗證碼錯誤（剩餘 {left} 次機會）'


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': '請先登入'}), 401
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': '請先登入'}), 401
        conn = get_db()
        user = conn.execute('SELECT is_admin FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        conn.close()
        if not user or not user['is_admin']:
            return jsonify({'error': '僅帝國作者（管理員）可執行此操作'}), 403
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
    # Admin is never auto-granted to the first registrant; must pass Gmail 2FA!
    try:
        cur = conn.execute(
            'INSERT INTO users (username, password_hash, public_key, is_admin) VALUES (?, ?, ?, 0)',
            (username, generate_password_hash(password), public_key)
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
            'is_admin': False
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

    # Admin accounts MUST complete Gmail 2FA before session is granted
    if user['is_admin']:
        store_key = f"login_2fa_{user['id']}"
        ok, err = issue_otp(store_key, user['id'], 'login_2fa', f"管理員帳號「{user['username']}」登入驗證")
        if not ok:
            return jsonify({'error': err}), 503
        session.pop('user_id', None)
        session['pending_2fa_user_id'] = user['id']
        return jsonify({
            'requires_2fa': True,
            'message': '偵測到管理員登入，已將 6 位數驗證碼寄送至綁定的 Gmail 信箱。'
        })

    session['user_id'] = user['id']
    return jsonify({
        'user': {
            'id': user['id'],
            'username': user['username'],
            'avatar': user['avatar'],
            'public_key': user['public_key'],
            'is_admin': False
        }
    })


@app.route('/api/login/verify-2fa', methods=['POST'])
def verify_login_2fa():
    pending_uid = session.get('pending_2fa_user_id')
    if not pending_uid:
        return jsonify({'error': '沒有進行中的雙重驗證請求，請重新登入'}), 400
    data = request.get_json() or {}
    code = (data.get('code') or '').strip()

    ok, err = verify_otp(f"login_2fa_{pending_uid}", pending_uid, 'login_2fa', code)
    if not ok:
        return jsonify({'error': err}), 401

    conn = get_db()
    user = conn.execute('SELECT id, username, avatar, public_key, is_admin FROM users WHERE id = ?', (pending_uid,)).fetchone()
    conn.close()
    if not user:
        session.clear()
        return jsonify({'error': '找不到帳號'}), 404

    session.pop('pending_2fa_user_id', None)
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


@app.route('/api/login/resend-2fa', methods=['POST'])
def resend_login_2fa():
    pending_uid = session.get('pending_2fa_user_id')
    if not pending_uid:
        return jsonify({'error': '沒有進行中的雙重驗證請求'}), 400
    conn = get_db()
    user = conn.execute('SELECT username FROM users WHERE id = ?', (pending_uid,)).fetchone()
    conn.close()
    if not user:
        return jsonify({'error': '找不到帳號'}), 404
    ok, err = issue_otp(f"login_2fa_{pending_uid}", pending_uid, 'login_2fa', f"管理員帳號「{user['username']}」登入驗證")
    if not ok:
        return jsonify({'error': err}), 429 if '等待' in (err or '') else 503
    return jsonify({'ok': True, 'message': '驗證碼已重新寄出，請檢查 Gmail 信箱。'})


# --- Admin Claim via Gmail 2FA (replaces racing to register first!) ---
@app.route('/api/admin/claim/request', methods=['POST'])
@login_required
def request_admin_claim():
    data = request.get_json() or {}
    submitted_email = (data.get('email') or '').strip().lower()
    if not submitted_email or not secrets.compare_digest(submitted_email, ADMIN_EMAIL):
        return jsonify({'error': '信箱與系統綁定的作者 Gmail 不符'}), 403

    uid = session['user_id']
    conn = get_db()
    user = conn.execute('SELECT username, is_admin FROM users WHERE id = ?', (uid,)).fetchone()
    conn.close()
    if not user:
        return jsonify({'error': '找不到帳號'}), 404
    if user['is_admin']:
        return jsonify({'error': '你已經是帝國作者（管理員）'}), 400

    ok, err = issue_otp(f"claim_admin_{uid}", uid, 'claim_admin', f"驗證「{user['username']}」成為帝國作者（管理員）")
    if not ok:
        return jsonify({'error': err}), 429 if '等待' in (err or '') else 503
    return jsonify({'ok': True, 'message': '已寄出 6 位數驗證碼至你的 Gmail，請查收並輸入。'})


@app.route('/api/admin/claim/verify', methods=['POST'])
@login_required
def verify_admin_claim():
    uid = session['user_id']
    data = request.get_json() or {}
    code = (data.get('code') or '').strip()

    ok, err = verify_otp(f"claim_admin_{uid}", uid, 'claim_admin', code)
    if not ok:
        return jsonify({'error': err}), 401

    conn = get_db()
    conn.execute('UPDATE users SET is_admin = 1 WHERE id = ?', (uid,))
    conn.commit()
    user = conn.execute('SELECT id, username, avatar, public_key, is_admin FROM users WHERE id = ?', (uid,)).fetchone()
    conn.close()
    return jsonify({
        'ok': True,
        'user': {
            'id': user['id'],
            'username': user['username'],
            'avatar': user['avatar'],
            'public_key': user['public_key'],
            'is_admin': bool(user['is_admin'])
        }
    })


# --- Admin Member Roster ---
@app.route('/api/admin/users', methods=['GET'])
@admin_required
def admin_list_users():
    conn = get_db()
    rows = conn.execute("""
        SELECT id, username, is_admin, created_at,
               CASE WHEN public_key != '' THEN 1 ELSE 0 END AS has_key
        FROM users
        ORDER BY id ASC
    """).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route('/api/admin/users/<int:target_id>', methods=['DELETE'])
@admin_required
def admin_delete_user(target_id):
    if target_id == session['user_id']:
        return jsonify({'error': '無法移除自己的管理員帳號'}), 400
    conn = get_db()
    target = conn.execute('SELECT id, is_admin FROM users WHERE id = ?', (target_id,)).fetchone()
    if not target:
        conn.close()
        return jsonify({'error': '找不到此成員'}), 404
    if target['is_admin']:
        conn.close()
        return jsonify({'error': '無法移除其他管理員帳號'}), 403

    conn.execute('DELETE FROM posts WHERE user_id = ?', (target_id,))
    conn.execute('DELETE FROM friends WHERE requester_id = ? OR addressee_id = ?', (target_id, target_id))
    conn.execute('DELETE FROM mails WHERE sender_id = ? OR recipient_id = ?', (target_id, target_id))
    conn.execute('DELETE FROM users WHERE id = ?', (target_id,))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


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
@admin_required
def create_channel():
    data = request.get_json() or {}
    name = (data.get('name') or '').strip()
    category = (data.get('category') or '自訂頻道').strip()
    description = (data.get('description') or '').strip()
    if not name:
        return jsonify({'error': '頻道名稱不可為空'}), 400
    conn = get_db()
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
@admin_required
def update_announcement():
    data = request.get_json() or {}
    title = (data.get('title') or '').strip()
    content = (data.get('content') or '').strip()
    if not title or not content:
        return jsonify({'error': '標題與內容不可為空'}), 400
    conn = get_db()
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
    rows = conn.execute("""
        SELECT p.id, p.content, p.image, p.likes, p.created_at, p.user_id,
               u.username, u.avatar, u.is_admin
        FROM posts p
        JOIN users u ON p.user_id = u.id
        ORDER BY p.id DESC LIMIT 50
    """).fetchall()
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
    accepted = conn.execute("""
        SELECT u.id, u.username, u.avatar, u.public_key, u.is_admin
        FROM friends f
        JOIN users u ON (CASE WHEN f.requester_id = ? THEN f.addressee_id ELSE f.requester_id END) = u.id
        WHERE (f.requester_id = ? OR f.addressee_id = ?) AND f.status = 'accepted'
    """, (uid, uid, uid)).fetchall()

    pending = conn.execute("""
        SELECT f.id as req_id, u.id, u.username, u.avatar
        FROM friends f
        JOIN users u ON f.requester_id = u.id
        WHERE f.addressee_id = ? AND f.status = 'pending'
    """, (uid,)).fetchall()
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
    exists = conn.execute("""
        SELECT id, status FROM friends
        WHERE (requester_id = ? AND addressee_id = ?) OR (requester_id = ? AND addressee_id = ?)
    """, (uid, target['id'], target['id'], uid)).fetchone()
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
    inbox = conn.execute("""
        SELECT m.*, u.username as peer_name, u.public_key as peer_public_key
        FROM mails m JOIN users u ON m.sender_id = u.id
        WHERE m.recipient_id = ? ORDER BY m.id DESC LIMIT 50
    """, (uid,)).fetchall()
    sent = conn.execute("""
        SELECT m.*, u.username as peer_name, u.public_key as peer_public_key
        FROM mails m JOIN users u ON m.recipient_id = u.id
        WHERE m.sender_id = ? ORDER BY m.id DESC LIMIT 50
    """, (uid,)).fetchall()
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
    conn.execute("""
        INSERT INTO mails (sender_id, recipient_id, subject_cipher, subject_iv, body_cipher, body_iv)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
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
    raw_ttl = data.get('ttl', 0)
    try:
        ttl = max(0, int(raw_ttl))
    except (TypeError, ValueError):
        ttl = 0
    emit('encrypted_message', {
        'room': room,
        'sender': data.get('sender', '匿名'),
        'avatar': data.get('avatar', ''),
        'ciphertext': data.get('ciphertext'),
        'iv': data.get('iv'),
        'msg_type': data.get('msg_type', 'text'),
        'ttl': ttl,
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
