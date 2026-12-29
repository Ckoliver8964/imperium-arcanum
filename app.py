import os
import json
import time
import base64
import threading
import hashlib
import sqlite3
import secrets
import smtplib
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime
from email.mime.text import MIMEText
from email.header import Header
from functools import wraps
from flask import Flask, render_template, request, jsonify, session, Response
from flask_socketio import SocketIO, join_room, leave_room, emit
from werkzeug.security import generate_password_hash, check_password_hash

try:
    import psycopg2
    import psycopg2.extras
    import psycopg2.pool
    HAS_PSYCOPG2 = True
except ImportError:
    psycopg2 = None
    HAS_PSYCOPG2 = False

# --- Configuration ---
RAW_DATABASE_URL = os.environ.get('DATABASE_URL', '').strip()
USE_PG = RAW_DATABASE_URL.startswith('postgres://') or RAW_DATABASE_URL.startswith('postgresql://')

if USE_PG and not HAS_PSYCOPG2:
    raise RuntimeError("已設定 DATABASE_URL 但尚未安裝 psycopg2-binary，請確認 requirements.txt")

def _normalize_pg_url(url: str) -> str:
    if url.startswith('postgres://'):
        url = 'postgresql://' + url[len('postgres://'):]
    parsed = urllib.parse.urlsplit(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    if 'sslmode' not in qs and parsed.hostname not in ('localhost', '127.0.0.1'):
        qs['sslmode'] = ['require']
    new_query = urllib.parse.urlencode(qs, doseq=True)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment))

PG_DSN = _normalize_pg_url(RAW_DATABASE_URL) if USE_PG else ''
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'imperium.db')

# Admin Gmail 2FA Configuration (overridable via Render Environment Variables)
ADMIN_EMAIL = os.environ.get('ADMIN_EMAIL', 'oilver1010913@gmail.com').strip().lower()
OTP_EXPIRE_SECONDS = 300
OTP_COOLDOWN_SECONDS = 30
OTP_MAX_ATTEMPTS = 5

# Stable SECRET_KEY across Render restarts when DATABASE_URL is configured
_default_secret = (
    hashlib.sha256(f"imperium-secret::{PG_DSN}::{ADMIN_EMAIL}".encode('utf-8')).hexdigest()
    if USE_PG else secrets.token_hex(32)
)

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', _default_secret)
app.config['MAX_CONTENT_LENGTH'] = 24 * 1024 * 1024

socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading', max_http_buffer_size=16 * 1024 * 1024)

# In-memory OTP store: key -> {code, expires_at, sent_at, attempts, user_id, purpose}
otp_store = {}

DB_INTEGRITY_ERRORS = (sqlite3.IntegrityError, psycopg2.IntegrityError) if HAS_PSYCOPG2 else (sqlite3.IntegrityError,)


def _serialize_val(v):
    if isinstance(v, datetime):
        return v.strftime('%Y-%m-%d %H:%M:%S')
    return v


def row_to_dict(row):
    if row is None:
        return None
    return {k: _serialize_val(row[k]) for k in row.keys()}


_pg_pool = None
_pg_pool_lock = threading.Lock()


def _get_pg_pool():
    global _pg_pool
    if _pg_pool is None:
        with _pg_pool_lock:
            if _pg_pool is None:
                _pg_pool = psycopg2.pool.ThreadedConnectionPool(
                    minconn=1,
                    maxconn=8,
                    dsn=PG_DSN,
                    connect_timeout=10,
                    keepalives=1,
                    keepalives_idle=30,
                    keepalives_interval=10,
                    keepalives_count=5
                )
    return _pg_pool


class DBWrapper:
    """Unified high-performance wrapper supporting pooled Supabase PostgreSQL & local SQLite."""
    def __init__(self):
        self.is_pg = USE_PG
        self._from_pool = False
        self._broken = False
        if self.is_pg:
            pool = _get_pg_pool()
            conn = pool.getconn()
            # Ensure pooled connection is still alive
            try:
                if conn.closed:
                    raise psycopg2.OperationalError("connection closed")
                with conn.cursor() as c:
                    c.execute("SELECT 1")
            except Exception:
                try:
                    pool.putconn(conn, close=True)
                except Exception:
                    pass
                conn = pool.getconn()
            self.conn = conn
            self._from_pool = True
        else:
            self.conn = sqlite3.connect(DB_PATH)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute('PRAGMA foreign_keys = ON')

    def _sql(self, sql: str) -> str:
        if self.is_pg:
            return sql.replace('?', '%s')
        return sql

    def execute(self, sql: str, params=()):
        q = self._sql(sql)
        if self.is_pg:
            try:
                cur = self.conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
                cur.execute(q, params)
                return cur
            except (psycopg2.OperationalError, psycopg2.InterfaceError):
                self._broken = True
                raise
        return self.conn.execute(q, params)

    def fetchone(self, sql: str, params=()):
        cur = self.execute(sql, params)
        row = cur.fetchone()
        if self.is_pg:
            cur.close()
        return row_to_dict(row)

    def fetchall(self, sql: str, params=()):
        cur = self.execute(sql, params)
        rows = cur.fetchall()
        if self.is_pg:
            cur.close()
        return [row_to_dict(r) for r in rows]

    def insert_returning_id(self, sql: str, params=()):
        if self.is_pg:
            cur = self.execute(sql + ' RETURNING id', params)
            row = cur.fetchone()
            cur.close()
            return row['id']
        cur = self.execute(sql, params)
        return cur.lastrowid

    def commit(self):
        self.conn.commit()

    def rollback(self):
        try:
            self.conn.rollback()
        except Exception:
            self._broken = True

    def close(self):
        if self.is_pg and self._from_pool:
            try:
                if not self._broken and not self.conn.closed:
                    try:
                        self.conn.rollback()
                    except Exception:
                        self._broken = True
                _get_pg_pool().putconn(self.conn, close=self._broken)
            except Exception:
                try:
                    self.conn.close()
                except Exception:
                    pass
        else:
            self.conn.close()


def get_db():
    return DBWrapper()


def _gen_aes256_b64():
    return base64.b64encode(secrets.token_bytes(32)).decode('ascii')


def init_db():
    db = get_db()
    pk = 'SERIAL PRIMARY KEY' if db.is_pg else 'INTEGER PRIMARY KEY AUTOINCREMENT'

    db.execute(f"""
        CREATE TABLE IF NOT EXISTS users (
            id {pk},
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            avatar TEXT DEFAULT '',
            public_key TEXT DEFAULT '',
            is_admin INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.execute(f"""
        CREATE TABLE IF NOT EXISTS channels (
            id {pk},
            name TEXT UNIQUE NOT NULL,
            category TEXT NOT NULL,
            description TEXT DEFAULT '',
            channel_key TEXT DEFAULT ''
        )
    """)
    # Safe migration for existing databases created before Phase 6.6
    if db.is_pg:
        db.execute("ALTER TABLE channels ADD COLUMN IF NOT EXISTS channel_key TEXT DEFAULT ''")
    else:
        ch_cols = [c['name'] for c in db.fetchall("PRAGMA table_info(channels)")]
        if 'channel_key' not in ch_cols:
            db.execute("ALTER TABLE channels ADD COLUMN channel_key TEXT DEFAULT ''")
    db.execute("""
        CREATE TABLE IF NOT EXISTS announcements (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.execute(f"""
        CREATE TABLE IF NOT EXISTS posts (
            id {pk},
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            image TEXT DEFAULT '',
            likes INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS post_likes (
            post_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (post_id, user_id),
            FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)
    db.execute(f"""
        CREATE TABLE IF NOT EXISTS friends (
            id {pk},
            requester_id INTEGER NOT NULL,
            addressee_id INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(requester_id, addressee_id)
        )
    """)
    db.execute(f"""
        CREATE TABLE IF NOT EXISTS mails (
            id {pk},
            sender_id INTEGER NOT NULL,
            recipient_id INTEGER NOT NULL,
            subject_cipher TEXT NOT NULL,
            subject_iv TEXT NOT NULL,
            body_cipher TEXT NOT NULL,
            body_iv TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(recipient_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS site_assets (
            asset_key TEXT PRIMARY KEY,
            mime_type TEXT NOT NULL,
            data_b64 TEXT NOT NULL,
            version TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    default_channels = [
        ('總部大廳', '帝國議會', '公開自動加密討論區，進入即可安全對話。'),
        ('密鑰議會', '帝國議會', '高機密自動加密情報頻道。'),
        ('文藝復興沙龍', '自由廣場', '哲學、密碼學與思想交流。'),
        ('暗影酒館', '自由廣場', '輕鬆閒聊與秘密聚會。')
    ]
    for name, cat, desc in default_channels:
        ckey = _gen_aes256_b64()
        if db.is_pg:
            db.execute(
                'INSERT INTO channels (name, category, description, channel_key) VALUES (?, ?, ?, ?) ON CONFLICT (name) DO NOTHING',
                (name, cat, desc, ckey)
            )
        else:
            db.execute(
                'INSERT OR IGNORE INTO channels (name, category, description, channel_key) VALUES (?, ?, ?, ?)',
                (name, cat, desc, ckey)
            )

    # Backfill automatic AES-256 keys for any existing channels that lack one
    missing_key_channels = db.fetchall("SELECT id FROM channels WHERE channel_key IS NULL OR channel_key = ''")
    for ch in missing_key_channels:
        db.execute("UPDATE channels SET channel_key = ? WHERE id = ?", (_gen_aes256_b64(), ch['id']))

    ann_title = '帝國創世公告 (Phase 6.5)'
    ann_content = (
        'Phase 6.5 實景奢華版上線：真實奧地利哈修塔特晨霧湖景、卡拉拉大理石《大衛像》與《雅典娜像》展台、'
        '標題兩側實拍級雅典愛奧尼亞石柱，並啟用 Supabase 資料庫連線池全面加速！'
    )
    if db.is_pg:
        db.execute(
            'INSERT INTO announcements (id, title, content) VALUES (1, ?, ?) ON CONFLICT (id) DO NOTHING',
            (ann_title, ann_content)
        )
    else:
        db.execute(
            'INSERT OR IGNORE INTO announcements (id, title, content) VALUES (1, ?, ?)',
            (ann_title, ann_content)
        )

    db.commit()
    db.close()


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
                'User-Agent': 'ImperiumArcanum/6.0'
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
            headers={'Content-Type': 'application/json', 'User-Agent': 'ImperiumArcanum/6.0'},
            method='POST'
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                if 200 <= resp.status < 400:
                    return True, None
                return False, f'Webhook 回傳狀態碼 {resp.status}'
        except Exception as e:
            return False, f'Webhook 寄信失敗：{str(e)}'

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
            return False, f'SMTP 寄信失敗（Render 免費方案封鎖 SMTP 埠號，請改用 RESEND_API_KEY）：{str(e)}'

    return False, '尚未在 Render Environment 設定寄信金鑰（請新增 RESEND_API_KEY）'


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
        db = get_db()
        user = db.fetchone('SELECT is_admin FROM users WHERE id = ?', (session['user_id'],))
        db.close()
        if not user or not user['is_admin']:
            return jsonify({'error': '僅帝國作者（管理員）可執行此操作'}), 403
        return f(*args, **kwargs)
    return decorated


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/health')
def health():
    return jsonify({
        'status': 'ok',
        'phase': '6.6',
        'database': 'postgresql' if USE_PG else 'sqlite'
    })


@app.route('/api/me')
def get_me():
    db_mode = 'postgresql' if USE_PG else 'sqlite'
    if 'user_id' not in session:
        return jsonify({'authenticated': False, 'db_mode': db_mode})
    db = get_db()
    user = db.fetchone('SELECT id, username, avatar, public_key, is_admin FROM users WHERE id = ?', (session['user_id'],))
    db.close()
    if not user:
        session.clear()
        return jsonify({'authenticated': False, 'db_mode': db_mode})
    return jsonify({
        'authenticated': True,
        'db_mode': db_mode,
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

    db = get_db()
    try:
        user_id = db.insert_returning_id(
            'INSERT INTO users (username, password_hash, public_key, is_admin) VALUES (?, ?, ?, 0)',
            (username, generate_password_hash(password), public_key)
        )
        db.commit()
    except DB_INTEGRITY_ERRORS:
        db.rollback()
        db.close()
        return jsonify({'error': '此名稱已被使用，請換一個'}), 409

    db.close()
    session['user_id'] = user_id
    return jsonify({
        'db_mode': 'postgresql' if USE_PG else 'sqlite',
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

    db = get_db()
    user = db.fetchone('SELECT * FROM users WHERE username = ?', (username,))
    db.close()

    if not user or not check_password_hash(user['password_hash'], password):
        return jsonify({'error': '帳號或密碼錯誤'}), 401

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
        'db_mode': 'postgresql' if USE_PG else 'sqlite',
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

    db = get_db()
    user = db.fetchone('SELECT id, username, avatar, public_key, is_admin FROM users WHERE id = ?', (pending_uid,))
    db.close()
    if not user:
        session.clear()
        return jsonify({'error': '找不到帳號'}), 404

    session.pop('pending_2fa_user_id', None)
    session['user_id'] = user['id']
    return jsonify({
        'db_mode': 'postgresql' if USE_PG else 'sqlite',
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
    db = get_db()
    user = db.fetchone('SELECT username FROM users WHERE id = ?', (pending_uid,))
    db.close()
    if not user:
        return jsonify({'error': '找不到帳號'}), 404
    ok, err = issue_otp(f"login_2fa_{pending_uid}", pending_uid, 'login_2fa', f"管理員帳號「{user['username']}」登入驗證")
    if not ok:
        return jsonify({'error': err}), 429 if '等待' in (err or '') else 503
    return jsonify({'ok': True, 'message': '驗證碼已重新寄出，請檢查 Gmail 信箱。'})


# --- Admin Claim via Gmail 2FA ---
@app.route('/api/admin/claim/request', methods=['POST'])
@login_required
def request_admin_claim():
    data = request.get_json() or {}
    submitted_email = (data.get('email') or '').strip().lower()
    if not submitted_email or not secrets.compare_digest(submitted_email, ADMIN_EMAIL):
        return jsonify({'error': '信箱與系統綁定的作者 Gmail 不符'}), 403

    uid = session['user_id']
    db = get_db()
    user = db.fetchone('SELECT username, is_admin FROM users WHERE id = ?', (uid,))
    db.close()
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

    db = get_db()
    db.execute('UPDATE users SET is_admin = 1 WHERE id = ?', (uid,))
    db.commit()
    user = db.fetchone('SELECT id, username, avatar, public_key, is_admin FROM users WHERE id = ?', (uid,))
    db.close()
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
    db = get_db()
    rows = db.fetchall("""
        SELECT id, username, is_admin, created_at,
               CASE WHEN public_key != '' THEN 1 ELSE 0 END AS has_key
        FROM users
        ORDER BY id ASC
    """)
    db.close()
    return jsonify({
        'db_mode': 'postgresql' if USE_PG else 'sqlite',
        'users': rows
    })


@app.route('/api/admin/users/<int:target_id>', methods=['DELETE'])
@admin_required
def admin_delete_user(target_id):
    if target_id == session['user_id']:
        return jsonify({'error': '無法移除自己的管理員帳號'}), 400
    db = get_db()
    target = db.fetchone('SELECT id, is_admin FROM users WHERE id = ?', (target_id,))
    if not target:
        db.close()
        return jsonify({'error': '找不到此成員'}), 404
    if target['is_admin']:
        db.close()
        return jsonify({'error': '無法移除其他管理員帳號'}), 403

    db.execute('DELETE FROM post_likes WHERE user_id = ? OR post_id IN (SELECT id FROM posts WHERE user_id = ?)', (target_id, target_id))
    db.execute('DELETE FROM posts WHERE user_id = ?', (target_id,))
    db.execute('DELETE FROM friends WHERE requester_id = ? OR addressee_id = ?', (target_id, target_id))
    db.execute('DELETE FROM mails WHERE sender_id = ? OR recipient_id = ?', (target_id, target_id))
    db.execute('DELETE FROM users WHERE id = ?', (target_id,))
    db.commit()
    db.close()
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
    db = get_db()
    db.execute('UPDATE users SET public_key = ? WHERE id = ?', (public_key, session['user_id']))
    db.commit()
    db.close()
    return jsonify({'ok': True})


@app.route('/api/avatar', methods=['POST'])
@login_required
def update_avatar():
    data = request.get_json() or {}
    avatar = data.get('avatar') or ''
    if len(avatar) > 600000:
        return jsonify({'error': '頭像檔案過大'}), 400
    db = get_db()
    db.execute('UPDATE users SET avatar = ? WHERE id = ?', (avatar, session['user_id']))
    db.commit()
    db.close()
    return jsonify({'ok': True, 'avatar': avatar})


# --- Channels & Announcement ---
@app.route('/api/channels', methods=['GET'])
def get_channels():
    is_authed = 'user_id' in session
    db = get_db()
    try:
        rows = db.fetchall('SELECT id, name, category, description, channel_key FROM channels ORDER BY category, id')
        updated = False
        for r in rows:
            if not r.get('channel_key'):
                new_key = _gen_aes256_b64()
                db.execute('UPDATE channels SET channel_key = ? WHERE id = ?', (new_key, r['id']))
                r['channel_key'] = new_key
                updated = True
        if updated:
            db.commit()
    finally:
        db.close()
    if not is_authed:
        for r in rows:
            r.pop('channel_key', None)
    return jsonify(rows)


@app.route('/api/channels', methods=['POST'])
@admin_required
def create_channel():
    data = request.get_json() or {}
    name = (data.get('name') or '').strip()
    category = (data.get('category') or '自訂頻道').strip()
    description = (data.get('description') or '').strip()
    if not name:
        return jsonify({'error': '頻道名稱不可為空'}), 400
    db = get_db()
    try:
        db.execute(
            'INSERT INTO channels (name, category, description, channel_key) VALUES (?, ?, ?, ?)',
            (name, category, description, _gen_aes256_b64())
        )
        db.commit()
    except DB_INTEGRITY_ERRORS:
        db.rollback()
        db.close()
        return jsonify({'error': '頻道名稱已存在'}), 409
    db.close()
    return jsonify({'ok': True})


@app.route('/api/announcement', methods=['GET'])
def get_announcement():
    db = get_db()
    row = db.fetchone('SELECT title, content, updated_at FROM announcements WHERE id = 1')
    db.close()
    return jsonify(row or {'title': '帝國創世公告', 'content': ''})


@app.route('/api/announcement', methods=['POST'])
@admin_required
def update_announcement():
    data = request.get_json() or {}
    title = (data.get('title') or '').strip()
    content = (data.get('content') or '').strip()
    if not title or not content:
        return jsonify({'error': '標題與內容不可為空'}), 400
    db = get_db()
    db.execute(
        'UPDATE announcements SET title = ?, content = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1',
        (title, content)
    )
    db.commit()
    db.close()
    socketio.emit('announcement_updated', {'title': title, 'content': content})
    return jsonify({'ok': True})


# --- Plaza Feed (Single-Like Heart Toggle & Full-Ratio Images) ---
@app.route('/api/posts', methods=['GET'])
@login_required
def get_posts():
    uid = session['user_id']
    db = get_db()
    rows = db.fetchall("""
        SELECT p.id, p.content, p.image, p.created_at, p.user_id,
               u.username, u.avatar, u.is_admin,
               (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.id) AS likes,
               CASE WHEN EXISTS (
                   SELECT 1 FROM post_likes pl WHERE pl.post_id = p.id AND pl.user_id = ?
               ) THEN 1 ELSE 0 END AS liked_by_me
        FROM posts p
        JOIN users u ON p.user_id = u.id
        ORDER BY p.id DESC LIMIT 50
    """, (uid,))
    db.close()
    for r in rows:
        r['liked_by_me'] = bool(r['liked_by_me'])
        r['is_admin'] = bool(r['is_admin'])
    return jsonify(rows)


@app.route('/api/posts', methods=['POST'])
@login_required
def create_post():
    data = request.get_json() or {}
    content = (data.get('content') or '').strip()
    image = data.get('image') or ''
    if not content and not image:
        return jsonify({'error': '內容或圖片不可皆為空'}), 400
    if len(image) > 4000000:
        return jsonify({'error': '圖片過大，請選擇較小的圖片'}), 400
    db = get_db()
    db.execute('INSERT INTO posts (user_id, content, image) VALUES (?, ?, ?)', (session['user_id'], content, image))
    db.commit()
    db.close()
    return jsonify({'ok': True})


@app.route('/api/posts/<int:post_id>/like', methods=['POST'])
@login_required
def toggle_like_post(post_id):
    uid = session['user_id']
    db = get_db()
    post = db.fetchone('SELECT id FROM posts WHERE id = ?', (post_id,))
    if not post:
        db.close()
        return jsonify({'error': '找不到貼文'}), 404

    existing = db.fetchone('SELECT 1 AS hit FROM post_likes WHERE post_id = ? AND user_id = ?', (post_id, uid))
    if existing:
        db.execute('DELETE FROM post_likes WHERE post_id = ? AND user_id = ?', (post_id, uid))
        liked = False
    else:
        try:
            db.execute('INSERT INTO post_likes (post_id, user_id) VALUES (?, ?)', (post_id, uid))
            liked = True
        except DB_INTEGRITY_ERRORS:
            db.rollback()
            liked = True

    cnt_row = db.fetchone('SELECT COUNT(*) AS cnt FROM post_likes WHERE post_id = ?', (post_id,))
    likes_count = int(cnt_row['cnt']) if cnt_row else 0
    db.execute('UPDATE posts SET likes = ? WHERE id = ?', (likes_count, post_id))
    db.commit()
    db.close()
    return jsonify({'likes': likes_count, 'liked': liked})


@app.route('/api/posts/<int:post_id>', methods=['DELETE'])
@login_required
def delete_post(post_id):
    db = get_db()
    me = db.fetchone('SELECT is_admin FROM users WHERE id = ?', (session['user_id'],))
    post = db.fetchone('SELECT user_id FROM posts WHERE id = ?', (post_id,))
    if not post:
        db.close()
        return jsonify({'error': '找不到貼文'}), 404
    if post['user_id'] != session['user_id'] and not (me and me['is_admin']):
        db.close()
        return jsonify({'error': '無權限刪除此貼文'}), 403
    db.execute('DELETE FROM post_likes WHERE post_id = ?', (post_id,))
    db.execute('DELETE FROM posts WHERE id = ?', (post_id,))
    db.commit()
    db.close()
    return jsonify({'ok': True})


# --- Friends & ECDH Public Keys ---
@app.route('/api/friends', methods=['GET'])
@login_required
def get_friends():
    uid = session['user_id']
    db = get_db()
    accepted = db.fetchall("""
        SELECT u.id, u.username, u.avatar, u.public_key, u.is_admin
        FROM friends f
        JOIN users u ON (CASE WHEN f.requester_id = ? THEN f.addressee_id ELSE f.requester_id END) = u.id
        WHERE (f.requester_id = ? OR f.addressee_id = ?) AND f.status = 'accepted'
    """, (uid, uid, uid))

    pending = db.fetchall("""
        SELECT f.id as req_id, u.id, u.username, u.avatar
        FROM friends f
        JOIN users u ON f.requester_id = u.id
        WHERE f.addressee_id = ? AND f.status = 'pending'
    """, (uid,))
    db.close()
    return jsonify({
        'friends': accepted,
        'pending': pending
    })


@app.route('/api/friends/request', methods=['POST'])
@login_required
def request_friend():
    data = request.get_json() or {}
    target_name = (data.get('username') or '').strip()
    uid = session['user_id']
    db = get_db()
    target = db.fetchone('SELECT id FROM users WHERE username = ?', (target_name,))
    if not target:
        db.close()
        return jsonify({'error': '找不到此使用者'}), 404
    if target['id'] == uid:
        db.close()
        return jsonify({'error': '不能加自己為好友'}), 400
    exists = db.fetchone("""
        SELECT id, status FROM friends
        WHERE (requester_id = ? AND addressee_id = ?) OR (requester_id = ? AND addressee_id = ?)
    """, (uid, target['id'], target['id'], uid))
    if exists:
        db.close()
        return jsonify({'error': '你們已經是好友或已送出邀請'}), 409
    db.execute("INSERT INTO friends (requester_id, addressee_id, status) VALUES (?, ?, 'pending')", (uid, target['id']))
    db.commit()
    db.close()
    return jsonify({'ok': True})


@app.route('/api/friends/respond', methods=['POST'])
@login_required
def respond_friend():
    data = request.get_json() or {}
    req_id = data.get('req_id')
    action = data.get('action')
    db = get_db()
    if action == 'accept':
        db.execute("UPDATE friends SET status = 'accepted' WHERE id = ? AND addressee_id = ?", (req_id, session['user_id']))
    else:
        db.execute('DELETE FROM friends WHERE id = ? AND addressee_id = ?', (req_id, session['user_id']))
    db.commit()
    db.close()
    return jsonify({'ok': True})


# --- Internal E2EE Mail ---
@app.route('/api/users/lookup/<username>', methods=['GET'])
@login_required
def lookup_user(username):
    db = get_db()
    u = db.fetchone('SELECT id, username, public_key FROM users WHERE username = ?', (username,))
    db.close()
    if not u:
        return jsonify({'error': '找不到此收件人'}), 404
    if not u['public_key']:
        return jsonify({'error': '該使用者尚未產生 ECDH 公鑰，請對方重新登入一次'}), 400
    return jsonify(u)


@app.route('/api/mail', methods=['GET'])
@login_required
def get_mails():
    uid = session['user_id']
    db = get_db()
    inbox = db.fetchall("""
        SELECT m.*, u.username as peer_name, u.public_key as peer_public_key
        FROM mails m JOIN users u ON m.sender_id = u.id
        WHERE m.recipient_id = ? ORDER BY m.id DESC LIMIT 50
    """, (uid,))
    sent = db.fetchall("""
        SELECT m.*, u.username as peer_name, u.public_key as peer_public_key
        FROM mails m JOIN users u ON m.recipient_id = u.id
        WHERE m.sender_id = ? ORDER BY m.id DESC LIMIT 50
    """, (uid,))
    db.close()
    return jsonify({
        'inbox': inbox,
        'sent': sent
    })


@app.route('/api/mail', methods=['POST'])
@login_required
def send_mail():
    data = request.get_json() or {}
    recipient_id = data.get('recipient_id')
    db = get_db()
    db.execute("""
        INSERT INTO mails (sender_id, recipient_id, subject_cipher, subject_iv, body_cipher, body_iv)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        session['user_id'], recipient_id,
        data.get('subject_cipher'), data.get('subject_iv'),
        data.get('body_cipher'), data.get('body_iv')
    ))
    db.commit()
    db.close()
    return jsonify({'ok': True})



@app.route('/api/notifications/summary', methods=['GET'])
@login_required
def notifications_summary():
    uid = session['user_id']
    try:
        since_mail_id = int(request.args.get('since_mail_id', 0))
    except (TypeError, ValueError):
        since_mail_id = 0

    db = get_db()
    pending_row = db.fetchone(
        "SELECT COUNT(*) AS cnt FROM friends WHERE addressee_id = ? AND status = 'pending'",
        (uid,)
    )
    mail_max_row = db.fetchone(
        "SELECT COALESCE(MAX(id), 0) AS max_id FROM mails WHERE recipient_id = ?",
        (uid,)
    )
    unread_mail_row = db.fetchone(
        "SELECT COUNT(*) AS cnt FROM mails WHERE recipient_id = ? AND id > ?",
        (uid, since_mail_id)
    )
    db.close()
    return jsonify({
        'pending_friends': int(pending_row['cnt']) if pending_row else 0,
        'latest_mail_id': int(mail_max_row['max_id']) if mail_max_row else 0,
        'unread_mails': int(unread_mail_row['cnt']) if unread_mail_row else 0
    })


# --- Socket.IO Blind Relay & WebRTC Signaling ---

# ==============================================================================
# REAL VISUAL ASSETS (HALLSTATT / DAVID / ATHENA / ATHENIAN IONIC COLUMN)
# Stored permanently in Supabase PostgreSQL + in-memory cache + HTTP immutable cache
# ==============================================================================
ALLOWED_SITE_ASSETS = ('hallstatt', 'david', 'athena', 'column')
_asset_cache = {}
_asset_cache_lock = threading.Lock()
STATIC_IMG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static', 'img')


def _find_static_fallback(key: str):
    if not os.path.isdir(STATIC_IMG_DIR):
        return None
    for ext, mime in (('.png', 'image/png'), ('.webp', 'image/webp'), ('.jpg', 'image/jpeg'), ('.jpeg', 'image/jpeg')):
        path = os.path.join(STATIC_IMG_DIR, f"{key}{ext}")
        if os.path.isfile(path):
            mtime = str(int(os.path.getmtime(path)))
            return (path, mime, f"static-{mtime}")
    return None


def _get_asset_cached(key: str):
    if key not in ALLOWED_SITE_ASSETS:
        return None
    with _asset_cache_lock:
        if key in _asset_cache:
            return _asset_cache[key]
    db = get_db()
    try:
        row = db.fetchone('SELECT mime_type, data_b64, version FROM site_assets WHERE asset_key = ?', (key,))
    finally:
        db.close()
    if row and row.get('data_b64'):
        try:
            raw = base64.b64decode(row['data_b64'])
            entry = {'mime': row['mime_type'], 'bytes': raw, 'version': row['version']}
            with _asset_cache_lock:
                _asset_cache[key] = entry
            return entry
        except Exception:
            return None
    static_fb = _find_static_fallback(key)
    if static_fb:
        path, mime, ver = static_fb
        with open(path, 'rb') as f:
            raw = f.read()
        entry = {'mime': mime, 'bytes': raw, 'version': ver}
        with _asset_cache_lock:
            _asset_cache[key] = entry
        return entry
    with _asset_cache_lock:
        _asset_cache[key] = None
    return None


@app.route('/api/site-assets', methods=['GET'])
def list_site_assets():
    db = get_db()
    try:
        rows = db.fetchall('SELECT asset_key, version FROM site_assets')
    finally:
        db.close()
    ver_map = {r['asset_key']: r['version'] for r in rows}
    result = {}
    for key in ALLOWED_SITE_ASSETS:
        if key in ver_map:
            v = ver_map[key]
            result[key] = {'exists': True, 'version': v, 'url': f'/asset/{key}?v={v}'}
        else:
            fb = _find_static_fallback(key)
            if fb:
                v = fb[2]
                result[key] = {'exists': True, 'version': v, 'url': f'/asset/{key}?v={v}'}
            else:
                result[key] = {'exists': False, 'version': '', 'url': ''}
    return jsonify(result)


@app.route('/asset/<key>', methods=['GET'])
def serve_site_asset(key):
    entry = _get_asset_cached(key)
    if not entry:
        return ('', 404)
    resp = Response(entry['bytes'], mimetype=entry['mime'])
    if request.args.get('v'):
        resp.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
    else:
        resp.headers['Cache-Control'] = 'public, max-age=300'
    resp.headers['ETag'] = f'"{entry["version"]}"'
    return resp


@app.route('/api/admin/site-assets', methods=['POST'])
@admin_required
def upload_site_asset():
    data = request.json or {}
    key = (data.get('key') or '').strip().lower()
    data_url = (data.get('data_url') or '').strip()
    if key not in ALLOWED_SITE_ASSETS:
        return jsonify({'error': '不支援的素材類型'}), 400
    if not data_url.startswith('data:image/') or ';base64,' not in data_url:
        return jsonify({'error': '圖片格式不正確'}), 400

    header, b64_payload = data_url.split(';base64,', 1)
    mime_type = header.replace('data:', '').strip()
    if mime_type not in ('image/png', 'image/jpeg', 'image/webp'):
        return jsonify({'error': '僅支援 PNG / JPEG / WebP 圖片'}), 400
    try:
        raw_bytes = base64.b64decode(b64_payload)
    except Exception:
        return jsonify({'error': '圖片編碼解析失敗'}), 400
    if len(raw_bytes) > 6 * 1024 * 1024:
        return jsonify({'error': '單張圖片壓縮後不可超過 6MB'}), 400

    version = hashlib.sha1(raw_bytes[:2048] + str(time.time()).encode()).hexdigest()[:12]
    db = get_db()
    try:
        if db.is_pg:
            db.execute(
                """
                INSERT INTO site_assets (asset_key, mime_type, data_b64, version, updated_at)
                VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT (asset_key) DO UPDATE SET
                    mime_type = EXCLUDED.mime_type,
                    data_b64 = EXCLUDED.data_b64,
                    version = EXCLUDED.version,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (key, mime_type, b64_payload, version)
            )
        else:
            db.execute(
                """
                INSERT INTO site_assets (asset_key, mime_type, data_b64, version, updated_at)
                VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(asset_key) DO UPDATE SET
                    mime_type = excluded.mime_type,
                    data_b64 = excluded.data_b64,
                    version = excluded.version,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (key, mime_type, b64_payload, version)
            )
        db.commit()
    finally:
        db.close()

    with _asset_cache_lock:
        _asset_cache[key] = {'mime': mime_type, 'bytes': raw_bytes, 'version': version}

    return jsonify({'status': 'ok', 'key': key, 'version': version, 'url': f'/asset/{key}?v={version}'})


@app.route('/api/admin/site-assets/<key>', methods=['DELETE'])
@admin_required
def delete_site_asset(key):
    key = key.strip().lower()
    if key not in ALLOWED_SITE_ASSETS:
        return jsonify({'error': '不支援的素材類型'}), 400
    db = get_db()
    try:
        db.execute('DELETE FROM site_assets WHERE asset_key = ?', (key,))
        db.commit()
    finally:
        db.close()
    with _asset_cache_lock:
        _asset_cache.pop(key, None)
    return jsonify({'status': 'deleted', 'key': key})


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
