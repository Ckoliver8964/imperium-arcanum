import os
import io
import re
import gzip
import json
import time
import base64
import hashlib
import sqlite3
import secrets
import smtplib
import threading
import urllib.request
import urllib.error
import urllib.parse
from collections import OrderedDict
from datetime import datetime, timedelta
from email.mime.text import MIMEText
from email.header import Header
from functools import wraps
from flask import Flask, render_template, request, jsonify, session, Response, redirect
from flask_socketio import SocketIO, join_room, leave_room, emit
from werkzeug.security import generate_password_hash, check_password_hash

try:
    import psycopg2
    import psycopg2.extras
    import psycopg2.pool
    import psycopg2.extensions
    HAS_PSYCOPG2 = True
except ImportError:
    psycopg2 = None
    HAS_PSYCOPG2 = False

# --- Configuration ---
RAW_DATABASE_URL = os.environ.get('DATABASE_URL', '').strip()
USE_PG = RAW_DATABASE_URL.startswith('postgres://') or RAW_DATABASE_URL.startswith('postgresql://')

if USE_PG and not HAS_PSYCOPG2:
    raise RuntimeError("已設定 DATABASE_URL 但尚未安裝 psycopg2-binary，請確認 requirements.txt")

# Optional Supabase Storage (works automatically if configured; otherwise falls back seamlessly to PostgreSQL/SQLite media_files)
SUPABASE_URL = os.environ.get('SUPABASE_URL', '').strip().rstrip('/')
SUPABASE_SERVICE_KEY = os.environ.get('SUPABASE_SERVICE_KEY', '').strip()
SUPABASE_BUCKET = os.environ.get('SUPABASE_BUCKET', 'imperium-media').strip()
USE_SUPABASE_STORAGE = bool(SUPABASE_URL and SUPABASE_SERVICE_KEY)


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

# Admin Gmail 2FA Configuration
ADMIN_EMAIL = os.environ.get('ADMIN_EMAIL', 'oilver1010913@gmail.com').strip().lower()
OTP_EXPIRE_SECONDS = 300
OTP_COOLDOWN_SECONDS = 30
OTP_MAX_ATTEMPTS = 5
MAX_MEDIA_UPLOAD_BYTES = 18 * 1024 * 1024  # 18 MB per video/image

_default_secret = (
    hashlib.sha256(f"imperium-secret::{PG_DSN}::{ADMIN_EMAIL}".encode('utf-8')).hexdigest()
    if USE_PG else secrets.token_hex(32)
)

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', _default_secret)
app.config['MAX_CONTENT_LENGTH'] = 24 * 1024 * 1024

socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading', max_http_buffer_size=16 * 1024 * 1024)

otp_store = {}
DB_INTEGRITY_ERRORS = (sqlite3.IntegrityError, psycopg2.IntegrityError) if HAS_PSYCOPG2 else (sqlite3.IntegrityError,)


# ==============================================================================
# PERFORMANCE: GZIP COMPRESSION + FAST IN-MEMORY TTL & LRU CACHES
# ==============================================================================
@app.after_request
def compress_response(response):
    if (
        response.status_code < 200 or response.status_code >= 300
        or response.direct_passthrough
        or 'Content-Encoding' in response.headers
        or 'gzip' not in request.headers.get('Accept-Encoding', '').lower()
    ):
        return response
    ctype = (response.content_type or '').lower()
    if not any(t in ctype for t in ('text/html', 'application/json', 'text/css', 'application/javascript')):
        return response
    body = response.get_data()
    if len(body) < 1024:
        return response
    gz = gzip.compress(body, compresslevel=5)
    response.set_data(gz)
    response.headers['Content-Encoding'] = 'gzip'
    response.headers['Content-Length'] = str(len(gz))
    response.headers['Vary'] = 'Accept-Encoding'
    return response


class SimpleTTLCache:
    def __init__(self):
        self._lock = threading.Lock()
        self._store = {}

    def get(self, key):
        with self._lock:
            item = self._store.get(key)
            if not item:
                return None
            exp, val = item
            if time.time() > exp:
                self._store.pop(key, None)
                return None
            return val

    def set(self, key, val, ttl=30.0):
        with self._lock:
            self._store[key] = (time.time() + ttl, val)

    def invalidate(self, *keys):
        with self._lock:
            for k in keys:
                self._store.pop(k, None)


class ByteLRUCache:
    """Thread-safe bounded RAM cache for hot media & avatars."""
    def __init__(self, max_bytes=48 * 1024 * 1024):
        self._lock = threading.Lock()
        self._max_bytes = max_bytes
        self._cur_bytes = 0
        self._data = OrderedDict()

    def get(self, key):
        with self._lock:
            val = self._data.get(key)
            if val is not None:
                self._data.move_to_end(key)
            return val

    def set(self, key, val, size_bytes):
        if size_bytes > self._max_bytes // 2:
            return
        with self._lock:
            old = self._data.pop(key, None)
            if old is not None:
                self._cur_bytes -= old[0]
            while self._cur_bytes + size_bytes > self._max_bytes and self._data:
                _, evicted = self._data.popitem(last=False)
                self._cur_bytes -= evicted[0]
            self._data[key] = (size_bytes, val)
            self._cur_bytes += size_bytes

    def delete(self, key):
        with self._lock:
            old = self._data.pop(key, None)
            if old is not None:
                self._cur_bytes -= old[0]


ttl_cache = SimpleTTLCache()
media_ram_cache = ByteLRUCache(max_bytes=48 * 1024 * 1024)
avatar_ram_cache = ByteLRUCache(max_bytes=12 * 1024 * 1024)


def _serialize_val(v):
    if isinstance(v, datetime):
        return v.strftime('%Y-%m-%d %H:%M:%S')
    if isinstance(v, memoryview):
        return bytes(v)
    return v


def row_to_dict(row):
    if row is None:
        return None
    return {k: _serialize_val(row[k]) for k in row.keys()}


# ==============================================================================
# ULTRA-FAST CONNECTION POOL (Eliminates redundant SELECT 1 & rollback RTTs!)
# ==============================================================================
_pg_pool = None
_pg_pool_lock = threading.Lock()
_conn_last_used = {}


def _get_pg_pool():
    global _pg_pool
    if _pg_pool is None:
        with _pg_pool_lock:
            if _pg_pool is None:
                _pg_pool = psycopg2.pool.ThreadedConnectionPool(
                    minconn=2,
                    maxconn=10,
                    dsn=PG_DSN,
                    connect_timeout=10,
                    keepalives=1,
                    keepalives_idle=30,
                    keepalives_interval=10,
                    keepalives_count=5
                )
    return _pg_pool


class DBWrapper:
    """High-performance DB wrapper: zero-overhead pooled PG (no per-call SELECT 1) & SQLite."""
    def __init__(self):
        self.is_pg = USE_PG
        self._from_pool = False
        self._broken = False
        if self.is_pg:
            pool = _get_pg_pool()
            conn = pool.getconn()
            now = time.time()
            last = _conn_last_used.get(id(conn), 0)
            # Only health-ping connections idle > 60s instead of EVERY request!
            if conn.closed or (last > 0 and now - last > 60):
                try:
                    if conn.closed:
                        raise psycopg2.OperationalError("closed")
                    with conn.cursor() as c:
                        c.execute("SELECT 1")
                    conn.rollback()
                except Exception:
                    try:
                        pool.putconn(conn, close=True)
                    except Exception:
                        pass
                    conn = pool.getconn()
            _conn_last_used[id(conn)] = now
            self.conn = conn
            self._from_pool = True
        else:
            self.conn = sqlite3.connect(DB_PATH)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute('PRAGMA foreign_keys = ON')

    def _sql(self, sql: str) -> str:
        return sql.replace('?', '%s') if self.is_pg else sql

    def _reacquire_pg(self):
        pool = _get_pg_pool()
        try:
            pool.putconn(self.conn, close=True)
        except Exception:
            pass
        self.conn = pool.getconn()
        self._broken = False
        _conn_last_used[id(self.conn)] = time.time()

    def execute(self, sql: str, params=()):
        q = self._sql(sql)
        if self.is_pg:
            for attempt in range(2):
                try:
                    cur = self.conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
                    cur.execute(q, params)
                    return cur
                except (psycopg2.OperationalError, psycopg2.InterfaceError):
                    self._broken = True
                    if attempt == 0:
                        self._reacquire_pg()
                        continue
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
                _conn_last_used[id(self.conn)] = time.time()
                if not self._broken and not self.conn.closed:
                    status = self.conn.info.transaction_status
                    # Only rollback if an open transaction exists — saves a full network RTT on clean reads!
                    if status != psycopg2.extensions.TRANSACTION_STATUS_IDLE:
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


def _safe_add_column(db, table, col_name, col_def):
    if db.is_pg:
        db.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {col_name} {col_def}")
    else:
        cols = [c['name'] for c in db.fetchall(f"PRAGMA table_info({table})")]
        if col_name not in cols:
            db.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")


def init_db():
    db = get_db()
    pk = 'SERIAL PRIMARY KEY' if db.is_pg else 'INTEGER PRIMARY KEY AUTOINCREMENT'
    blob_col = 'BYTEA' if db.is_pg else 'BLOB'

    db.execute(f"""
        CREATE TABLE IF NOT EXISTS users (
            id {pk},
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            avatar TEXT DEFAULT '',
            bio TEXT DEFAULT '',
            avatar_version TEXT DEFAULT '',
            public_key TEXT DEFAULT '',
            is_admin INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    _safe_add_column(db, 'users', 'bio', "TEXT DEFAULT ''")
    _safe_add_column(db, 'users', 'avatar_version', "TEXT DEFAULT ''")

    db.execute(f"""
        CREATE TABLE IF NOT EXISTS channels (
            id {pk},
            name TEXT UNIQUE NOT NULL,
            category TEXT NOT NULL,
            description TEXT DEFAULT '',
            channel_key TEXT DEFAULT ''
        )
    """)
    _safe_add_column(db, 'channels', 'channel_key', "TEXT DEFAULT ''")

    db.execute("""
        CREATE TABLE IF NOT EXISTS announcements (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    db.execute(f"""
        CREATE TABLE IF NOT EXISTS media_files (
            id {pk},
            user_id INTEGER NOT NULL,
            mime_type TEXT NOT NULL,
            media_kind TEXT NOT NULL DEFAULT 'image',
            data_bin {blob_col},
            external_url TEXT DEFAULT '',
            size_bytes INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    db.execute(f"""
        CREATE TABLE IF NOT EXISTS posts (
            id {pk},
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            image TEXT DEFAULT '',
            media_id INTEGER,
            media_type TEXT DEFAULT '',
            visibility TEXT DEFAULT 'public',
            is_reel INTEGER DEFAULT 0,
            likes INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)
    _safe_add_column(db, 'posts', 'media_id', 'INTEGER')
    _safe_add_column(db, 'posts', 'media_type', "TEXT DEFAULT ''")
    _safe_add_column(db, 'posts', 'visibility', "TEXT DEFAULT 'public'")
    _safe_add_column(db, 'posts', 'is_reel', 'INTEGER DEFAULT 0')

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
        CREATE TABLE IF NOT EXISTS post_comments (
            id {pk},
            post_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    db.execute(f"""
        CREATE TABLE IF NOT EXISTS stories (
            id {pk},
            user_id INTEGER NOT NULL,
            media_id INTEGER NOT NULL,
            media_type TEXT NOT NULL DEFAULT 'image',
            caption TEXT DEFAULT '',
            visibility TEXT NOT NULL DEFAULT 'public',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(media_id) REFERENCES media_files(id) ON DELETE CASCADE
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS story_views (
            story_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            viewed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (story_id, user_id),
            FOREIGN KEY(story_id) REFERENCES stories(id) ON DELETE CASCADE,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    db.execute(f"""
        CREATE TABLE IF NOT EXISTS mentions (
            id {pk},
            mentioned_user_id INTEGER NOT NULL,
            actor_user_id INTEGER NOT NULL,
            post_id INTEGER,
            comment_id INTEGER,
            is_read INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(mentioned_user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(actor_user_id) REFERENCES users(id) ON DELETE CASCADE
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
        CREATE TABLE IF NOT EXISTS user_settings (
            user_id INTEGER PRIMARY KEY,
            notify_enabled INTEGER DEFAULT 1,
            notify_channels INTEGER DEFAULT 1,
            notify_dm INTEGER DEFAULT 1,
            notify_groups INTEGER DEFAULT 1,
            notify_mail INTEGER DEFAULT 1,
            notify_mentions INTEGER DEFAULT 1,
            notify_sound INTEGER DEFAULT 1,
            show_online INTEGER DEFAULT 1,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS user_blocks (
            blocker_id INTEGER NOT NULL,
            blocked_id INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (blocker_id, blocked_id),
            FOREIGN KEY(blocker_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(blocked_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    db.execute(f"""
        CREATE TABLE IF NOT EXISTS private_groups (
            id {pk},
            name TEXT NOT NULL,
            description TEXT DEFAULT '',
            creator_id INTEGER NOT NULL,
            group_key TEXT NOT NULL,
            bg_media_id INTEGER,
            bg_preset TEXT DEFAULT '',
            bg_dim INTEGER DEFAULT 55,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(creator_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)
    _safe_add_column(db, 'private_groups', 'bg_media_id', 'INTEGER')
    _safe_add_column(db, 'private_groups', 'bg_preset', "TEXT DEFAULT ''")
    _safe_add_column(db, 'private_groups', 'bg_dim', 'INTEGER DEFAULT 55')

    db.execute(f"""
        CREATE TABLE IF NOT EXISTS chat_messages (
            id {pk},
            msg_id TEXT UNIQUE NOT NULL,
            room TEXT NOT NULL,
            sender_id INTEGER NOT NULL,
            sender_name TEXT NOT NULL,
            ciphertext TEXT NOT NULL,
            iv TEXT NOT NULL,
            msg_type TEXT NOT NULL DEFAULT 'text',
            is_dm INTEGER DEFAULT 0,
            is_group INTEGER DEFAULT 0,
            group_id INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    db.execute(f"""
        CREATE TABLE IF NOT EXISTS time_capsules (
            id {pk},
            sender_id INTEGER NOT NULL,
            recipient_id INTEGER NOT NULL,
            title TEXT NOT NULL DEFAULT '神秘時間膠囊',
            content_cipher TEXT NOT NULL,
            content_iv TEXT NOT NULL,
            image_cipher TEXT DEFAULT '',
            image_iv TEXT DEFAULT '',
            unlock_at TIMESTAMP NOT NULL,
            opened_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(recipient_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    db.execute(f"""
        CREATE TABLE IF NOT EXISTS group_vaults (
            id {pk},
            group_id INTEGER NOT NULL,
            creator_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            content_cipher TEXT NOT NULL,
            content_iv TEXT NOT NULL,
            image_cipher TEXT DEFAULT '',
            image_iv TEXT DEFAULT '',
            required_keys INTEGER NOT NULL DEFAULT 2,
            is_unlocked INTEGER DEFAULT 0,
            unlocked_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(group_id) REFERENCES private_groups(id) ON DELETE CASCADE,
            FOREIGN KEY(creator_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS group_vault_keys (
            vault_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            inserted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (vault_id, user_id),
            FOREIGN KEY(vault_id) REFERENCES group_vaults(id) ON DELETE CASCADE,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS private_group_members (
            group_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            role TEXT NOT NULL DEFAULT 'member',
            joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (group_id, user_id),
            FOREIGN KEY(group_id) REFERENCES private_groups(id) ON DELETE CASCADE,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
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

    # Performance indexes
    for idx_sql in (
        'CREATE INDEX IF NOT EXISTS idx_posts_reel_id ON posts(is_reel, id DESC)',
        'CREATE INDEX IF NOT EXISTS idx_posts_user ON posts(user_id, id DESC)',
        'CREATE INDEX IF NOT EXISTS idx_comments_post ON post_comments(post_id, id ASC)',
        'CREATE INDEX IF NOT EXISTS idx_stories_exp ON stories(expires_at DESC)',
        'CREATE INDEX IF NOT EXISTS idx_mentions_user ON mentions(mentioned_user_id, is_read)',
        'CREATE INDEX IF NOT EXISTS idx_friends_pair ON friends(requester_id, addressee_id, status)',
        'CREATE INDEX IF NOT EXISTS idx_blocks_pair ON user_blocks(blocker_id, blocked_id)',
        'CREATE INDEX IF NOT EXISTS idx_grp_members_user ON private_group_members(user_id, group_id)',
        'CREATE INDEX IF NOT EXISTS idx_chat_room_id ON chat_messages(room, id DESC)',
        'CREATE INDEX IF NOT EXISTS idx_chat_msgid ON chat_messages(msg_id)',
        'CREATE INDEX IF NOT EXISTS idx_capsules_rec ON time_capsules(recipient_id, unlock_at)',
        'CREATE INDEX IF NOT EXISTS idx_capsules_snd ON time_capsules(sender_id, unlock_at)',
        'CREATE INDEX IF NOT EXISTS idx_vaults_grp ON group_vaults(group_id, id DESC)'
    ):
        try:
            db.execute(idx_sql)
        except Exception:
            pass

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

    missing_key_channels = db.fetchall("SELECT id FROM channels WHERE channel_key IS NULL OR channel_key = ''")
    for ch in missing_key_channels:
        db.execute("UPDATE channels SET channel_key = ? WHERE id = ?", (_gen_aes256_b64(), ch['id']))

    # Ensure existing users with avatars have an avatar_version for fast URL-based avatar caching
    users_with_av = db.fetchall("SELECT id FROM users WHERE avatar != '' AND (avatar_version IS NULL OR avatar_version = '')")
    for u in users_with_av:
        db.execute("UPDATE users SET avatar_version = ? WHERE id = ?", (secrets.token_hex(4), u['id']))

    ann_title = '帝國創世公告 (Phase 8 完整版)'
    ann_content = (
        'Phase 8 終極完成版上線：新增密友即時在線綠燈、自訂多人自動加密私人群組、'
        '全站紅底白字未讀通知徽章與提示音，以及個人設定（關閉通知、隱身模式、封鎖名單）！'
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


# ==============================================================================
# HELPERS: AVATARS, MENTIONS, FRIENDSHIP, MEDIA STORAGE
# ==============================================================================
MENTION_RE = re.compile(r'@([A-Za-z0-9_\-\u4e00-\u9fff]{2,24})')


DEFAULT_AVATAR_SVG_BYTES = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#F5DFAB"/><stop offset="100%" stop-color="#B88E46"/></linearGradient></defs><rect width="64" height="64" rx="32" fill="#162231"/><circle cx="32" cy="32" r="30" fill="none" stroke="#C9A96A" stroke-opacity="0.45" stroke-width="2"/><path d="M16 42L19 23L27 31L32 20L37 31L45 23L48 42Z" fill="url(#g)"/><rect x="16" y="44" width="32" height="3.5" rx="1.75" fill="#E6CB90"/><circle cx="19" cy="21" r="2.2" fill="#FAF0D7"/><circle cx="32" cy="18" r="2.5" fill="#FAF0D7"/><circle cx="45" cy="21" r="2.2" fill="#FAF0D7"/></svg>'
).encode('utf-8')


def avatar_url_for(user_id, avatar_version, has_avatar=True):
    if not has_avatar:
        return ''
    if avatar_version:
        return f'/avatar/{user_id}?v={avatar_version}'
    return f'/avatar/{user_id}'


def _get_friend_ids(db, uid):
    rows = db.fetchall("""
        SELECT CASE WHEN requester_id = ? THEN addressee_id ELSE requester_id END AS fid
        FROM friends
        WHERE (requester_id = ? OR addressee_id = ?) AND status = 'accepted'
    """, (uid, uid, uid))
    return {r['fid'] for r in rows}



# ==============================================================================
# PHASE 8: REAL-TIME PRESENCE, USER SETTINGS & BLOCK HELPERS (#4, #12)
# ==============================================================================
_presence_lock = threading.Lock()
_sid_to_user = {}      # sid -> {'id': uid, 'username': uname}
_user_sids = {}        # uid -> set(sids)
_user_stealth = {}     # uid -> bool (True means hide online status)

DEFAULT_USER_SETTINGS = {
    'notify_enabled': True,
    'notify_channels': True,
    'notify_dm': True,
    'notify_groups': True,
    'notify_mail': True,
    'notify_mentions': True,
    'notify_sound': True,
    'show_online': True
}


def _is_user_online(uid: int) -> bool:
    with _presence_lock:
        if _user_stealth.get(uid, False):
            return False
        return bool(_user_sids.get(uid))


def _get_user_settings(db, uid: int) -> dict:
    row = db.fetchone('SELECT * FROM user_settings WHERE user_id = ?', (uid,))
    if not row:
        return dict(DEFAULT_USER_SETTINGS)
    out = {}
    for k, default_v in DEFAULT_USER_SETTINGS.items():
        val = row.get(k)
        out[k] = bool(default_v if val is None else val)
    return out


def _get_block_sets(db, uid: int):
    """Returns (blocked_by_me_ids, blocked_me_ids, blocked_by_me_usernames)."""
    rows = db.fetchall("""
        SELECT b.blocker_id, b.blocked_id, u.username AS blocked_username
        FROM user_blocks b
        JOIN users u ON b.blocked_id = u.id
        WHERE b.blocker_id = ? OR b.blocked_id = ?
    """, (uid, uid))
    by_me = set()
    me_blocked = set()
    by_me_names = []
    for r in rows:
        if r['blocker_id'] == uid:
            by_me.add(r['blocked_id'])
            by_me_names.append(r['blocked_username'])
        if r['blocked_id'] == uid:
            me_blocked.add(r['blocker_id'])
    return by_me, me_blocked, by_me_names


def _is_blocked_pair(db, uid1: int, uid2: int) -> bool:
    row = db.fetchone("""
        SELECT 1 AS hit FROM user_blocks
        WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)
    """, (uid1, uid2, uid2, uid1))
    return bool(row)


def _broadcast_presence_to_friends(uid: int, username: str, online: bool):
    db = get_db()
    try:
        rows = db.fetchall("""
            SELECT u.username
            FROM friends f
            JOIN users u ON (CASE WHEN f.requester_id = ? THEN f.addressee_id ELSE f.requester_id END) = u.id
            WHERE (f.requester_id = ? OR f.addressee_id = ?) AND f.status = 'accepted'
        """, (uid, uid, uid))
    finally:
        db.close()
    for r in rows:
        socketio.emit('presence_update', {
            'user_id': uid,
            'username': username,
            'online': online
        }, room=f"user_{r['username']}")


def _fetch_user_groups(db, uid: int):
    groups = db.fetchall("""
        SELECT g.id, g.name, g.description, g.creator_id, g.group_key,
               g.bg_media_id, g.bg_preset, g.bg_dim, g.created_at,
               m.role AS my_role
        FROM private_groups g
        JOIN private_group_members m ON g.id = m.group_id
        WHERE m.user_id = ?
        ORDER BY g.id DESC
    """, (uid,))
    if not groups:
        return []
    gids = [g['id'] for g in groups]
    placeholders = ','.join(['?'] * len(gids))
    members = db.fetchall(f"""
        SELECT m.group_id, m.user_id, m.role, u.username, u.avatar_version,
               CASE WHEN u.avatar != '' THEN 1 ELSE 0 END AS has_av, u.is_admin
        FROM private_group_members m
        JOIN users u ON m.user_id = u.id
        WHERE m.group_id IN ({placeholders})
        ORDER BY CASE WHEN m.role = 'owner' THEN 0 ELSE 1 END, u.username ASC
    """, tuple(gids))
    by_gid = {gid: [] for gid in gids}
    for mem in members:
        by_gid[mem['group_id']].append({
            'id': mem['user_id'],
            'username': mem['username'],
            'avatar': avatar_url_for(mem['user_id'], mem.get('avatar_version'), bool(mem.get('has_av'))),
            'role': mem['role'],
            'is_admin': bool(mem['is_admin']),
            'online': _is_user_online(mem['user_id'])
        })
    result = []
    for g in groups:
        mems = by_gid.get(g['id'], [])
        result.append({
            'id': g['id'],
            'room': f"grp_{g['id']}",
            'name': g['name'],
            'description': g.get('description') or '',
            'creator_id': g['creator_id'],
            'group_key': g['group_key'],
            'my_role': g['my_role'],
            'is_owner': g['creator_id'] == uid,
            'member_count': len(mems),
            'members': mems,
            'bg_url': f"/media/{g['bg_media_id']}" if g.get('bg_media_id') else '',
            'bg_preset': g.get('bg_preset') or '',
            'bg_dim': int(g.get('bg_dim') if g.get('bg_dim') is not None else 55),
            'created_at': g['created_at']
        })
    return result


def _record_mentions(db, actor_id, text, post_id=None, comment_id=None):
    if not text:
        return []
    names = list(dict.fromkeys(MENTION_RE.findall(text)))[:10]
    if not names:
        return []
    notified = []
    for uname in names:
        row = db.fetchone('SELECT id, username FROM users WHERE username = ?', (uname,))
        if row and row['id'] != actor_id:
            db.execute(
                'INSERT INTO mentions (mentioned_user_id, actor_user_id, post_id, comment_id, is_read) VALUES (?, ?, ?, ?, 0)',
                (row['id'], actor_id, post_id, comment_id)
            )
            notified.append(row['username'])
    return notified


def _upload_to_supabase_storage(raw_bytes: bytes, mime_type: str, ext: str):
    if not USE_SUPABASE_STORAGE:
        return ''
    obj_name = f"{datetime.utcnow().strftime('%Y%m')}/{secrets.token_hex(12)}.{ext}"
    url = f"{SUPABASE_URL}/storage/v1/object/{SUPABASE_BUCKET}/{obj_name}"
    req = urllib.request.Request(
        url,
        data=raw_bytes,
        headers={
            'Authorization': f'Bearer {SUPABASE_SERVICE_KEY}',
            'apikey': SUPABASE_SERVICE_KEY,
            'Content-Type': mime_type,
            'x-upsert': 'true'
        },
        method='POST'
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            if 200 <= resp.status < 300:
                return f"{SUPABASE_URL}/storage/v1/object/public/{SUPABASE_BUCKET}/{obj_name}"
    except Exception:
        return ''
    return ''


def _save_media_bytes(db, user_id: int, raw_bytes: bytes, mime_type: str, media_kind: str):
    ext_map = {
        'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif',
        'video/mp4': 'mp4', 'video/webm': 'webm', 'video/quicktime': 'mov', 'video/ogg': 'ogv'
    }
    ext = ext_map.get(mime_type, 'bin')
    external_url = _upload_to_supabase_storage(raw_bytes, mime_type, ext) if USE_SUPABASE_STORAGE else ''
    if external_url:
        media_id = db.insert_returning_id(
            'INSERT INTO media_files (user_id, mime_type, media_kind, data_bin, external_url, size_bytes) VALUES (?, ?, ?, NULL, ?, ?)',
            (user_id, mime_type, media_kind, external_url, len(raw_bytes))
        )
    else:
        blob_val = psycopg2.Binary(raw_bytes) if db.is_pg else sqlite3.Binary(raw_bytes)
        media_id = db.insert_returning_id(
            'INSERT INTO media_files (user_id, mime_type, media_kind, data_bin, external_url, size_bytes) VALUES (?, ?, ?, ?, ?, ?)',
            (user_id, mime_type, media_kind, blob_val, '', len(raw_bytes))
        )
        media_ram_cache.set(media_id, {'mime': mime_type, 'bytes': raw_bytes, 'external_url': ''}, len(raw_bytes))
    return media_id


def _load_media_record(media_id: int):
    cached = media_ram_cache.get(media_id)
    if cached is not None:
        return cached
    db = get_db()
    try:
        row = db.fetchone('SELECT mime_type, data_bin, external_url, size_bytes FROM media_files WHERE id = ?', (media_id,))
    finally:
        db.close()
    if not row:
        return None
    raw = bytes(row['data_bin']) if row.get('data_bin') is not None else b''
    entry = {'mime': row['mime_type'], 'bytes': raw, 'external_url': row.get('external_url') or ''}
    if raw:
        media_ram_cache.set(media_id, entry, len(raw))
    return entry


# ==============================================================================
# 2FA EMAIL & AUTH DECORATORS
# ==============================================================================
def send_2fa_email(to_email, code, action_label):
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
            'from': from_addr, 'to': [to_email], 'subject': subject,
            'html': html_body, 'text': text_body
        }).encode('utf-8')
        req = urllib.request.Request(
            'https://api.resend.com/emails',
            data=payload,
            headers={
                'Authorization': f'Bearer {resend_key}',
                'Content-Type': 'application/json',
                'User-Agent': 'ImperiumArcanum/8.0'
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
            'to': to_email, 'subject': subject, 'body': text_body,
            'html': html_body, 'code': code,
            'secret': os.environ.get('MAIL_WEBHOOK_SECRET', '')
        }).encode('utf-8')
        req = urllib.request.Request(
            webhook_url, data=payload,
            headers={'Content-Type': 'application/json', 'User-Agent': 'ImperiumArcanum/8.0'},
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
            return False, f'SMTP 寄信失敗：{str(e)}'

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
        'code': code, 'expires_at': now + OTP_EXPIRE_SECONDS,
        'sent_at': now, 'attempts': 0, 'user_id': user_id, 'purpose': purpose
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
        try:
            user = db.fetchone('SELECT is_admin FROM users WHERE id = ?', (session['user_id'],))
        finally:
            db.close()
        if not user or not user['is_admin']:
            return jsonify({'error': '僅帝國作者（管理員）可執行此操作'}), 403
        return f(*args, **kwargs)
    return decorated


# ==============================================================================
# CACHED CORE HELPERS (Channels, Announcement, Site Assets)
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


def _get_channels_cached(db=None, include_keys=False):
    cached = ttl_cache.get('channels_full')
    if cached is None:
        own_db = db is None
        if own_db:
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
            if own_db:
                db.close()
        cached = rows
        ttl_cache.set('channels_full', cached, ttl=60.0)
    if include_keys:
        return [dict(r) for r in cached]
    return [{k: v for k, v in r.items() if k != 'channel_key'} for r in cached]


def _get_announcement_cached(db=None):
    cached = ttl_cache.get('announcement')
    if cached is not None:
        return cached
    own_db = db is None
    if own_db:
        db = get_db()
    try:
        row = db.fetchone('SELECT title, content, updated_at FROM announcements WHERE id = 1')
    finally:
        if own_db:
            db.close()
    res = row or {'title': '帝國創世公告', 'content': ''}
    ttl_cache.set('announcement', res, ttl=60.0)
    return res


def _get_site_assets_manifest_cached(db=None):
    cached = ttl_cache.get('site_assets_manifest')
    if cached is not None:
        return cached
    own_db = db is None
    if own_db:
        db = get_db()
    try:
        rows = db.fetchall('SELECT asset_key, version FROM site_assets')
    finally:
        if own_db:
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
    ttl_cache.set('site_assets_manifest', result, ttl=120.0)
    return result


# ==============================================================================
# CORE ROUTES & SINGLE-CALL BOOTSTRAP (Eliminates 6-request startup waterfall!)
# ==============================================================================
@app.route('/')
def index():
    return render_template('index.html')



# ==============================================================================
# PWA (PROGRESSIVE WEB APP): MANIFEST, SERVICE WORKER & OFFLINE SCREEN
# ==============================================================================
@app.route('/manifest.webmanifest', methods=['GET'])
def pwa_manifest():
    manifest = {
        'id': '/',
        'name': 'Imperium Arcanum',
        'short_name': 'Imperium',
        'description': 'Imperium Arcanum Liberum Utopicum Novi Saeculi — 端對端加密社群與通訊平台',
        'start_url': '/',
        'scope': '/',
        'display': 'standalone',
        'orientation': 'any',
        'background_color': '#0B121B',
        'theme_color': '#0B121B',
        'lang': 'zh-Hant',
        'categories': ['social', 'communication'],
        'icons': [
            {'src': '/static/img/icon-192.png', 'sizes': '192x192', 'type': 'image/png', 'purpose': 'any'},
            {'src': '/static/img/icon-512.png', 'sizes': '512x512', 'type': 'image/png', 'purpose': 'any'},
            {'src': '/static/img/icon-maskable-512.png', 'sizes': '512x512', 'type': 'image/png', 'purpose': 'maskable'}
        ],
        'shortcuts': [
            {'name': '加密頻道', 'short_name': '頻道', 'url': '/?view=channels', 'icons': [{'src': '/static/img/icon-192.png', 'sizes': '192x192'}]},
            {'name': '帝國廣場', 'short_name': '廣場', 'url': '/?view=plaza', 'icons': [{'src': '/static/img/icon-192.png', 'sizes': '192x192'}]},
            {'name': '密友私訊', 'short_name': '密友', 'url': '/?view=dm', 'icons': [{'src': '/static/img/icon-192.png', 'sizes': '192x192'}]},
            {'name': '私人群組', 'short_name': '群組', 'url': '/?view=groups', 'icons': [{'src': '/static/img/icon-192.png', 'sizes': '192x192'}]}
        ]
    }
    resp = Response(json.dumps(manifest, ensure_ascii=False), mimetype='application/manifest+json; charset=utf-8')
    resp.headers['Cache-Control'] = 'public, max-age=3600'
    return resp


@app.route('/offline', methods=['GET'])
def pwa_offline():
    offline_html = """<!DOCTYPE html>
<html lang="zh-Hant">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <meta name="theme-color" content="#0B121B" />
  <title>Imperium Arcanum — 連線中</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh; display: flex; align-items: center; justify-content: center;
      padding: 24px; background: #0B121B; color: #F3EFE6;
      font-family: Georgia, 'Noto Serif TC', serif;
    }
    .card {
      max-width: 360px; width: 100%; text-align: center;
      background: rgba(16, 25, 38, 0.94); border: 1px solid rgba(224, 194, 130, 0.5);
      border-radius: 16px; padding: 30px 24px; box-shadow: 0 20px 50px rgba(0,0,0,0.6);
    }
    img { width: 88px; height: 88px; border-radius: 20px; margin-bottom: 16px; border: 1px solid rgba(224,194,130,0.45); }
    h1 { font-size: 1.25rem; color: #E6CB90; letter-spacing: 1.5px; margin-bottom: 10px; }
    p { font-size: 0.88rem; color: #D6DFEA; line-height: 1.6; margin-bottom: 20px; }
    button {
      background: linear-gradient(145deg, #D9BA7C 0%, #A98544 100%);
      color: #10151C; border: none; border-radius: 9px; padding: 10px 22px;
      font-weight: 700; font-size: 0.9rem; cursor: pointer;
    }
  </style>
</head>
<body>
  <div class="card">
    <img src="/static/img/icon-192.png" alt="Imperium" />
    <h1>IMPERIUM ARCANUM</h1>
    <p>目前暫時無法連線至伺服器。<br/>可能是網路中斷，或 Render 雲端伺服器正在喚醒中（約需 20～30 秒）。</p>
    <button onclick="location.reload()">重新連線</button>
  </div>
</body>
</html>"""
    resp = Response(offline_html, mimetype='text/html; charset=utf-8')
    resp.headers['Cache-Control'] = 'public, max-age=3600'
    return resp


@app.route('/sw.js', methods=['GET'])
def pwa_service_worker():
    sw_js = """const CACHE_NAME = 'imperium-shell-v4';
const AVATAR_CACHE = 'imperium-avatars-v1';
const PRECACHE_URLS = [
  '/offline',
  '/manifest.webmanifest',
  '/static/img/icon-192.png',
  '/static/img/icon-512.png',
  '/static/img/icon-180.png'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(PRECACHE_URLS))
      .then(() => self.skipWaiting())
      .catch(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((k) => k !== CACHE_NAME && k !== AVATAR_CACHE).map((k) => caches.delete(k))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // Never cache live API, sockets, or uploaded large media
  if (
    url.pathname.startsWith('/api/') ||
    url.pathname.startsWith('/socket.io') ||
    url.pathname.startsWith('/media/')
  ) {
    return;
  }

  // Versioned immutable avatars (/avatar/<id>?v=xxxx): cache-first for zero-flicker mobile PWA
  if (url.pathname.startsWith('/avatar/')) {
    if (!url.searchParams.has('v')) return;
    event.respondWith(
      caches.open(AVATAR_CACHE).then(async (cache) => {
        const cached = await cache.match(req);
        if (cached) return cached;
        try {
          const networkResp = await fetch(req);
          if (networkResp && networkResp.ok) {
            const ct = networkResp.headers.get('content-type') || '';
            if (ct.startsWith('image/') && !ct.includes('svg')) {
              cache.put(req, networkResp.clone());
            }
          }
          return networkResp;
        } catch {
          return cached || Response.error();
        }
      })
    );
    return;
  }

  // Page navigations: Network-first with graceful /offline fallback
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req).catch(() => caches.match('/offline'))
    );
    return;
  }

  // Static images & site assets: Stale-while-revalidate for instant App launch
  if (url.pathname.startsWith('/static/img/') || url.pathname.startsWith('/asset/')) {
    event.respondWith(
      caches.open(CACHE_NAME).then(async (cache) => {
        const cached = await cache.match(req);
        const fetchPromise = fetch(req).then((networkResp) => {
          if (networkResp && networkResp.ok) {
            cache.put(req, networkResp.clone());
          }
          return networkResp;
        }).catch(() => cached);
        return cached || fetchPromise;
      })
    );
  }
});
"""
    resp = Response(sw_js, mimetype='application/javascript; charset=utf-8')
    resp.headers['Service-Worker-Allowed'] = '/'
    resp.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    return resp


@app.route('/api/health')
def health():
    return jsonify({
        'status': 'ok',
        'phase': '10-mega-vault-capsule',
        'database': 'postgresql' if USE_PG else 'sqlite',
        'media_storage': 'supabase_storage' if USE_SUPABASE_STORAGE else 'database_stream'
    })


@app.route('/api/bootstrap')
def bootstrap():
    db_mode = 'postgresql' if USE_PG else 'sqlite'
    uid = session.get('user_id')
    try:
        since_mail_id = int(request.args.get('since_mail_id', 0))
    except (TypeError, ValueError):
        since_mail_id = 0

    user_payload = None
    user_settings = dict(DEFAULT_USER_SETTINGS)
    blocked_usernames = []
    user_groups = []
    notif = {'pending_friends': 0, 'latest_mail_id': 0, 'unread_mails': 0, 'unread_mentions': 0}

    db = get_db()
    try:
        if uid:
            u = db.fetchone(
                'SELECT id, username, bio, avatar_version, CASE WHEN avatar != \'\' THEN 1 ELSE 0 END AS has_av, public_key, is_admin FROM users WHERE id = ?',
                (uid,)
            )
            if u:
                user_payload = {
                    'id': u['id'],
                    'username': u['username'],
                    'bio': u.get('bio') or '',
                    'avatar': avatar_url_for(u['id'], u.get('avatar_version'), bool(u.get('has_av'))),
                    'public_key': u['public_key'],
                    'is_admin': bool(u['is_admin'])
                }
                stats = db.fetchone("""
                    SELECT
                        (SELECT COUNT(*) FROM friends WHERE addressee_id = ? AND status = 'pending') AS pending_friends,
                        (SELECT COALESCE(MAX(id), 0) FROM mails WHERE recipient_id = ?) AS latest_mail_id,
                        (SELECT COUNT(*) FROM mails WHERE recipient_id = ? AND id > ?) AS unread_mails,
                        (SELECT COUNT(*) FROM mentions WHERE mentioned_user_id = ? AND is_read = 0) AS unread_mentions
                """, (uid, uid, uid, since_mail_id, uid))
                if stats:
                    notif = {k: int(stats[k] or 0) for k in notif}
                user_settings = _get_user_settings(db, uid)
                with _presence_lock:
                    _user_stealth[uid] = not user_settings.get('show_online', True)
                _, _, blocked_usernames = _get_block_sets(db, uid)
                user_groups = _fetch_user_groups(db, uid)
            else:
                session.clear()

        channels = _get_channels_cached(db=db, include_keys=bool(user_payload))
        announcement = _get_announcement_cached(db=db)
        site_assets = _get_site_assets_manifest_cached(db=db)
    finally:
        db.close()

    return jsonify({
        'authenticated': bool(user_payload),
        'db_mode': db_mode,
        'user': user_payload,
        'channels': channels,
        'announcement': announcement,
        'site_assets': site_assets,
        'notifications': notif,
        'settings': user_settings,
        'blocked_usernames': blocked_usernames,
        'groups': user_groups
    })


@app.route('/api/me')
def get_me():
    db_mode = 'postgresql' if USE_PG else 'sqlite'
    if 'user_id' not in session:
        return jsonify({'authenticated': False, 'db_mode': db_mode})
    db = get_db()
    try:
        user = db.fetchone(
            "SELECT id, username, bio, avatar_version, CASE WHEN avatar != '' THEN 1 ELSE 0 END AS has_av, public_key, is_admin FROM users WHERE id = ?",
            (session['user_id'],)
        )
    finally:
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
            'bio': user.get('bio') or '',
            'avatar': avatar_url_for(user['id'], user.get('avatar_version'), bool(user.get('has_av'))),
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
            'id': user_id, 'username': username, 'bio': '',
            'avatar': '', 'public_key': public_key, 'is_admin': False
        }
    })


@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    db = get_db()
    try:
        user = db.fetchone('SELECT * FROM users WHERE username = ?', (username,))
    finally:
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
            'id': user['id'], 'username': user['username'],
            'bio': user.get('bio') or '',
            'avatar': avatar_url_for(user['id'], user.get('avatar_version'), bool(user.get('avatar'))),
            'public_key': user['public_key'], 'is_admin': False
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
    try:
        user = db.fetchone(
            "SELECT id, username, bio, avatar_version, CASE WHEN avatar != '' THEN 1 ELSE 0 END AS has_av, public_key, is_admin FROM users WHERE id = ?",
            (pending_uid,)
        )
    finally:
        db.close()
    if not user:
        session.clear()
        return jsonify({'error': '找不到帳號'}), 404

    session.pop('pending_2fa_user_id', None)
    session['user_id'] = user['id']
    return jsonify({
        'db_mode': 'postgresql' if USE_PG else 'sqlite',
        'user': {
            'id': user['id'], 'username': user['username'],
            'bio': user.get('bio') or '',
            'avatar': avatar_url_for(user['id'], user.get('avatar_version'), bool(user.get('has_av'))),
            'public_key': user['public_key'], 'is_admin': bool(user['is_admin'])
        }
    })


@app.route('/api/login/resend-2fa', methods=['POST'])
def resend_login_2fa():
    pending_uid = session.get('pending_2fa_user_id')
    if not pending_uid:
        return jsonify({'error': '沒有進行中的雙重驗證請求'}), 400
    db = get_db()
    try:
        user = db.fetchone('SELECT username FROM users WHERE id = ?', (pending_uid,))
    finally:
        db.close()
    if not user:
        return jsonify({'error': '找不到帳號'}), 404
    ok, err = issue_otp(f"login_2fa_{pending_uid}", pending_uid, 'login_2fa', f"管理員帳號「{user['username']}」登入驗證")
    if not ok:
        return jsonify({'error': err}), 429 if '等待' in (err or '') else 503
    return jsonify({'ok': True, 'message': '驗證碼已重新寄出，請檢查 Gmail 信箱。'})


# --- Admin Claim & Roster ---
@app.route('/api/admin/claim/request', methods=['POST'])
@login_required
def request_admin_claim():
    data = request.get_json() or {}
    submitted_email = (data.get('email') or '').strip().lower()
    if not submitted_email or not secrets.compare_digest(submitted_email, ADMIN_EMAIL):
        return jsonify({'error': '信箱與系統綁定的作者 Gmail 不符'}), 403
    uid = session['user_id']
    db = get_db()
    try:
        user = db.fetchone('SELECT username, is_admin FROM users WHERE id = ?', (uid,))
    finally:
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
    try:
        db.execute('UPDATE users SET is_admin = 1 WHERE id = ?', (uid,))
        db.commit()
        user = db.fetchone(
            "SELECT id, username, bio, avatar_version, CASE WHEN avatar != '' THEN 1 ELSE 0 END AS has_av, public_key, is_admin FROM users WHERE id = ?",
            (uid,)
        )
    finally:
        db.close()
    return jsonify({
        'ok': True,
        'user': {
            'id': user['id'], 'username': user['username'],
            'bio': user.get('bio') or '',
            'avatar': avatar_url_for(user['id'], user.get('avatar_version'), bool(user.get('has_av'))),
            'public_key': user['public_key'], 'is_admin': bool(user['is_admin'])
        }
    })


@app.route('/api/admin/users', methods=['GET'])
@admin_required
def admin_list_users():
    db = get_db()
    try:
        rows = db.fetchall("""
            SELECT id, username, is_admin, created_at,
                   CASE WHEN public_key != '' THEN 1 ELSE 0 END AS has_key
            FROM users ORDER BY id ASC
        """)
    finally:
        db.close()
    return jsonify({'db_mode': 'postgresql' if USE_PG else 'sqlite', 'users': rows})


@app.route('/api/admin/users/<int:target_id>', methods=['DELETE'])
@admin_required
def admin_delete_user(target_id):
    if target_id == session['user_id']:
        return jsonify({'error': '無法移除自己的管理員帳號'}), 400
    db = get_db()
    try:
        target = db.fetchone('SELECT id, is_admin FROM users WHERE id = ?', (target_id,))
        if not target:
            return jsonify({'error': '找不到此成員'}), 404
        if target['is_admin']:
            return jsonify({'error': '無法移除其他管理員帳號'}), 403
        db.execute('DELETE FROM mentions WHERE mentioned_user_id = ? OR actor_user_id = ?', (target_id, target_id))
        db.execute('DELETE FROM story_views WHERE user_id = ?', (target_id,))
        db.execute('DELETE FROM stories WHERE user_id = ?', (target_id,))
        db.execute('DELETE FROM post_comments WHERE user_id = ?', (target_id,))
        db.execute('DELETE FROM post_likes WHERE user_id = ? OR post_id IN (SELECT id FROM posts WHERE user_id = ?)', (target_id, target_id))
        db.execute('DELETE FROM posts WHERE user_id = ?', (target_id,))
        db.execute('DELETE FROM media_files WHERE user_id = ?', (target_id,))
        db.execute('DELETE FROM user_settings WHERE user_id = ?', (target_id,))
        db.execute('DELETE FROM user_blocks WHERE blocker_id = ? OR blocked_id = ?', (target_id, target_id))
        db.execute('DELETE FROM private_group_members WHERE user_id = ?', (target_id,))
        db.execute('DELETE FROM private_groups WHERE creator_id = ?', (target_id,))
        db.execute('DELETE FROM friends WHERE requester_id = ? OR addressee_id = ?', (target_id, target_id))
        db.execute('DELETE FROM chat_messages WHERE sender_id = ?', (target_id,))
        db.execute('DELETE FROM time_capsules WHERE sender_id = ? OR recipient_id = ?', (target_id, target_id))
        db.execute('DELETE FROM group_vault_keys WHERE user_id = ?', (target_id,))
        db.execute('DELETE FROM group_vaults WHERE creator_id = ?', (target_id,))
        db.execute('DELETE FROM mails WHERE sender_id = ? OR recipient_id = ?', (target_id, target_id))
        db.execute('DELETE FROM users WHERE id = ?', (target_id,))
        db.commit()
        avatar_ram_cache.delete(target_id)
    finally:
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
    try:
        db.execute('UPDATE users SET public_key = ? WHERE id = ?', (public_key, session['user_id']))
        db.commit()
    finally:
        db.close()
    return jsonify({'ok': True})


# ==============================================================================
# CACHED AVATAR STREAMING & PROFILE MANAGEMENT (#6, #7)
# ==============================================================================
def _default_avatar_response():
    resp = Response(DEFAULT_AVATAR_SVG_BYTES, mimetype='image/svg+xml; charset=utf-8')
    resp.headers['Cache-Control'] = 'public, max-age=60'
    return resp


@app.route('/avatar/<int:user_id>', methods=['GET'])
def serve_user_avatar(user_id):
    req_v = (request.args.get('v') or '').strip()
    cached = avatar_ram_cache.get(user_id)
    if cached is not None and req_v and cached.get('ver') != req_v:
        cached = None
    if cached is None:
        db = get_db()
        try:
            row = db.fetchone('SELECT avatar, avatar_version FROM users WHERE id = ?', (user_id,))
        finally:
            db.close()
        if not row or not row.get('avatar'):
            return _default_avatar_response()
        av_str = (row['avatar'] or '').strip()
        if av_str.startswith('data:image/') and ';base64,' in av_str:
            hdr, b64 = av_str.split(';base64,', 1)
            mime = hdr.replace('data:', '').split(';')[0].strip() or 'image/jpeg'
            try:
                raw = base64.b64decode(b64.strip())
            except Exception:
                return _default_avatar_response()
            if not raw:
                return _default_avatar_response()
            cached = {'mime': mime, 'bytes': raw, 'ver': row.get('avatar_version') or '1'}
            avatar_ram_cache.set(user_id, cached, len(raw))
        else:
            return _default_avatar_response()
    resp = Response(cached['bytes'], mimetype=cached['mime'])
    if req_v and cached.get('ver') == req_v:
        resp.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
    else:
        resp.headers['Cache-Control'] = 'public, max-age=300'
    return resp


@app.route('/api/avatar', methods=['POST'])
@login_required
def update_avatar():
    data = request.get_json() or {}
    avatar = (data.get('avatar') or '').strip()
    if len(avatar) > 600000:
        return jsonify({'error': '頭像檔案過大'}), 400
    if not avatar.startswith('data:image/') or ';base64,' not in avatar:
        return jsonify({'error': '頭像格式無效，請重新選擇圖片'}), 400
    hdr, b64 = avatar.split(';base64,', 1)
    mime = hdr.replace('data:', '').split(';')[0].strip() or 'image/jpeg'
    try:
        raw = base64.b64decode(b64.strip())
        if not raw:
            return jsonify({'error': '頭像內容為空'}), 400
    except Exception:
        return jsonify({'error': '頭像資料解碼失敗'}), 400
    uid = session['user_id']
    ver = secrets.token_hex(4)
    db = get_db()
    try:
        db.execute('UPDATE users SET avatar = ?, avatar_version = ? WHERE id = ?', (avatar, ver, uid))
        db.commit()
    finally:
        db.close()
    avatar_ram_cache.set(uid, {'mime': mime, 'bytes': raw, 'ver': ver}, len(raw))
    return jsonify({'ok': True, 'avatar': avatar_url_for(uid, ver, True)})


@app.route('/api/profile', methods=['POST'])
@login_required
def update_my_profile():
    data = request.get_json() or {}
    bio = (data.get('bio') or '').strip()[:300]
    uid = session['user_id']
    db = get_db()
    try:
        db.execute('UPDATE users SET bio = ? WHERE id = ?', (bio, uid))
        db.commit()
    finally:
        db.close()
    return jsonify({'ok': True, 'bio': bio})


@app.route('/api/users/search', methods=['GET'])
@login_required
def search_users():
    q = (request.args.get('q') or '').strip()
    limit = min(12, max(1, int(request.args.get('limit', 8) or 8)))
    db = get_db()
    try:
        if q:
            like_pat = f"%{q}%"
            if db.is_pg:
                rows = db.fetchall("""
                    SELECT id, username, bio, avatar_version,
                           CASE WHEN avatar != '' THEN 1 ELSE 0 END AS has_av,
                           is_admin
                    FROM users
                    WHERE username ILIKE ?
                    ORDER BY CASE WHEN LOWER(username) LIKE LOWER(?) THEN 0 ELSE 1 END, username ASC
                    LIMIT ?
                """, (like_pat, f"{q}%", limit))
            else:
                rows = db.fetchall("""
                    SELECT id, username, bio, avatar_version,
                           CASE WHEN avatar != '' THEN 1 ELSE 0 END AS has_av,
                           is_admin
                    FROM users
                    WHERE LOWER(username) LIKE LOWER(?)
                    ORDER BY CASE WHEN LOWER(username) LIKE LOWER(?) THEN 0 ELSE 1 END, username ASC
                    LIMIT ?
                """, (like_pat, f"{q}%", limit))
        else:
            rows = db.fetchall("""
                SELECT id, username, bio, avatar_version,
                       CASE WHEN avatar != '' THEN 1 ELSE 0 END AS has_av,
                       is_admin
                FROM users
                ORDER BY id DESC LIMIT ?
            """, (limit,))
    finally:
        db.close()
    uid = session['user_id']
    db2 = get_db()
    try:
        by_me, me_blocked, _ = _get_block_sets(db2, uid)
    finally:
        db2.close()
    return jsonify([
        {
            'id': r['id'],
            'username': r['username'],
            'bio': (r.get('bio') or '')[:80],
            'avatar': avatar_url_for(r['id'], r.get('avatar_version'), bool(r.get('has_av'))),
            'is_admin': bool(r['is_admin']),
            'online': _is_user_online(r['id']),
            'is_blocked': r['id'] in by_me
        }
        for r in rows if r['id'] not in me_blocked
    ])


@app.route('/api/users/<username>/profile', methods=['GET'])
@login_required
def get_user_profile(username):
    viewer_id = session['user_id']
    db = get_db()
    try:
        target = db.fetchone(
            "SELECT id, username, bio, avatar_version, CASE WHEN avatar != '' THEN 1 ELSE 0 END AS has_av, is_admin, created_at FROM users WHERE username = ?",
            (username,)
        )
        if not target:
            return jsonify({'error': '找不到此使用者'}), 404
        tid = target['id']
        is_me = (tid == viewer_id)
        friend_status = 'self'
        if not is_me:
            fr = db.fetchone("""
                SELECT id, requester_id, status FROM friends
                WHERE (requester_id = ? AND addressee_id = ?) OR (requester_id = ? AND addressee_id = ?)
            """, (viewer_id, tid, tid, viewer_id))
            if fr:
                if fr['status'] == 'accepted':
                    friend_status = 'accepted'
                elif fr['requester_id'] == viewer_id:
                    friend_status = 'pending_sent'
                else:
                    friend_status = 'pending_received'
            else:
                friend_status = 'none'

        by_me, me_blocked, _ = _get_block_sets(db, viewer_id)
        is_blocked_by_me = tid in by_me
        has_blocked_me = tid in me_blocked
        is_friend = (friend_status == 'accepted') and not is_blocked_by_me and not has_blocked_me
        allowed_vis = ['public', 'friends', 'private'] if is_me else (['public', 'friends'] if is_friend else ['public'])
        vis_placeholders = ','.join(['?'] * len(allowed_vis))

        posts = db.fetchall(f"""
            SELECT p.id, p.content, p.image, p.media_id, p.media_type, p.visibility, p.is_reel, p.created_at, p.user_id,
                   (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.id) AS likes,
                   (SELECT COUNT(*) FROM post_comments pc WHERE pc.post_id = p.id) AS comment_count,
                   CASE WHEN EXISTS (
                       SELECT 1 FROM post_likes pl WHERE pl.post_id = p.id AND pl.user_id = ?
                   ) THEN 1 ELSE 0 END AS liked_by_me
            FROM posts p
            WHERE p.user_id = ? AND COALESCE(p.visibility, 'public') IN ({vis_placeholders})
            ORDER BY p.id DESC LIMIT 60
        """, (viewer_id, tid, *allowed_vis))

        friend_cnt_row = db.fetchone(
            "SELECT COUNT(*) AS cnt FROM friends WHERE (requester_id = ? OR addressee_id = ?) AND status = 'accepted'",
            (tid, tid)
        )
        now_str = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        story_cnt_row = db.fetchone(
            f"SELECT COUNT(*) AS cnt FROM stories WHERE user_id = ? AND expires_at > ? AND visibility IN ({vis_placeholders})",
            (tid, now_str, *allowed_vis)
        )
    finally:
        db.close()

    formatted_posts = []
    formatted_reels = []
    for p in posts:
        m_url = f"/media/{p['media_id']}" if p.get('media_id') else (p.get('image') or '')
        m_type = p.get('media_type') or ('image' if m_url else '')
        item = {
            'id': p['id'],
            'user_id': p['user_id'],
            'username': target['username'],
            'avatar': avatar_url_for(tid, target.get('avatar_version'), bool(target.get('has_av'))),
            'is_admin': bool(target['is_admin']),
            'content': p['content'],
            'media_url': m_url,
            'media_type': m_type,
            'visibility': p.get('visibility') or 'public',
            'is_reel': bool(p.get('is_reel')),
            'likes': int(p['likes'] or 0),
            'comment_count': int(p['comment_count'] or 0),
            'liked_by_me': bool(p['liked_by_me']),
            'created_at': p['created_at']
        }
        if item['is_reel']:
            formatted_reels.append(item)
        else:
            formatted_posts.append(item)

    return jsonify({
        'user': {
            'id': tid,
            'username': target['username'],
            'bio': target.get('bio') or '',
            'avatar': avatar_url_for(tid, target.get('avatar_version'), bool(target.get('has_av'))),
            'is_admin': bool(target['is_admin']),
            'created_at': target['created_at'],
            'is_me': is_me,
            'online': _is_user_online(tid) if (is_me or is_friend) else False,
            'is_blocked_by_me': is_blocked_by_me,
            'has_blocked_me': has_blocked_me,
            'friend_status': friend_status,
            'post_count': 0 if (is_blocked_by_me or has_blocked_me) else len(formatted_posts),
            'reel_count': len(formatted_reels),
            'friend_count': int(friend_cnt_row['cnt']) if friend_cnt_row else 0,
            'active_story_count': int(story_cnt_row['cnt']) if story_cnt_row else 0
        },
        'posts': [] if (is_blocked_by_me or has_blocked_me) else formatted_posts,
        'reels': [] if (is_blocked_by_me or has_blocked_me) else formatted_reels
    })


# ==============================================================================
# MEDIA UPLOAD & HTTP RANGE STREAMING (#2 VIDEO / IMAGE / REELS / STORIES)
# ==============================================================================
ALLOWED_IMAGE_MIMES = {'image/jpeg', 'image/png', 'image/webp', 'image/gif'}
ALLOWED_VIDEO_MIMES = {'video/mp4', 'video/webm', 'video/quicktime', 'video/ogg'}


@app.route('/api/media/upload', methods=['POST'])
@login_required
def upload_media():
    if 'file' not in request.files:
        return jsonify({'error': '未選擇檔案'}), 400
    f = request.files['file']
    mime = (f.mimetype or '').split(';')[0].strip().lower()
    if mime in ALLOWED_IMAGE_MIMES:
        kind = 'image'
    elif mime in ALLOWED_VIDEO_MIMES:
        kind = 'video'
    else:
        return jsonify({'error': '不支援的檔案格式，請上傳圖片（JPG/PNG/WebP）或影片（MP4/WebM/MOV）'}), 400

    raw = f.read()
    if not raw:
        return jsonify({'error': '檔案內容為空'}), 400
    if len(raw) > MAX_MEDIA_UPLOAD_BYTES:
        return jsonify({'error': f'檔案過大，單檔上限為 {MAX_MEDIA_UPLOAD_BYTES // (1024*1024)} MB'}), 400

    db = get_db()
    try:
        media_id = _save_media_bytes(db, session['user_id'], raw, mime, kind)
        db.commit()
    finally:
        db.close()

    return jsonify({
        'media_id': media_id,
        'media_type': kind,
        'url': f'/media/{media_id}',
        'size_bytes': len(raw)
    })


@app.route('/media/<int:media_id>', methods=['GET'])
def serve_media(media_id):
    entry = _load_media_record(media_id)
    if not entry:
        return ('', 404)
    if entry.get('external_url'):
        return redirect(entry['external_url'], code=302)

    data = entry['bytes']
    mime = entry['mime']
    total = len(data)
    range_header = request.headers.get('Range')

    if range_header and range_header.startswith('bytes='):
        m = re.match(r'bytes=(\d*)-(\d*)', range_header)
        if m:
            start = int(m.group(1)) if m.group(1) else 0
            end = int(m.group(2)) if m.group(2) else min(start + 2 * 1024 * 1024 - 1, total - 1)
            if start >= total:
                return Response(status=416, headers={'Content-Range': f'bytes */{total}'})
            end = min(end, total - 1)
            chunk = data[start:end + 1]
            resp = Response(chunk, status=206, mimetype=mime, direct_passthrough=True)
            resp.headers['Content-Range'] = f'bytes {start}-{end}/{total}'
            resp.headers['Accept-Ranges'] = 'bytes'
            resp.headers['Content-Length'] = str(len(chunk))
            resp.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
            return resp

    resp = Response(data, status=200, mimetype=mime, direct_passthrough=True)
    resp.headers['Accept-Ranges'] = 'bytes'
    resp.headers['Content-Length'] = str(total)
    resp.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
    return resp


# ==============================================================================
# CHANNELS & ANNOUNCEMENT
# ==============================================================================
@app.route('/api/channels', methods=['GET'])
def get_channels():
    return jsonify(_get_channels_cached(include_keys=('user_id' in session)))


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
        ttl_cache.invalidate('channels_full')
    except DB_INTEGRITY_ERRORS:
        db.rollback()
        db.close()
        return jsonify({'error': '頻道名稱已存在'}), 409
    db.close()
    return jsonify({'ok': True})


@app.route('/api/announcement', methods=['GET'])
def get_announcement():
    return jsonify(_get_announcement_cached())


@app.route('/api/announcement', methods=['POST'])
@admin_required
def update_announcement():
    data = request.get_json() or {}
    title = (data.get('title') or '').strip()
    content = (data.get('content') or '').strip()
    if not title or not content:
        return jsonify({'error': '標題與內容不可為空'}), 400
    db = get_db()
    try:
        db.execute(
            'UPDATE announcements SET title = ?, content = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1',
            (title, content)
        )
        db.commit()
        ttl_cache.invalidate('announcement')
    finally:
        db.close()
    socketio.emit('announcement_updated', {'title': title, 'content': content})
    return jsonify({'ok': True})


# ==============================================================================
# PLAZA POSTS, REELS, VISIBILITY, LIKES, COMMENTS & @MENTIONS (#2, #3, #6, #9, #16)
# ==============================================================================
@app.route('/api/posts', methods=['GET'])
@login_required
def get_posts():
    uid = session['user_id']
    kind = (request.args.get('kind') or 'post').strip().lower()
    is_reel = 1 if kind == 'reel' else 0
    db = get_db()
    try:
        friend_ids = _get_friend_ids(db, uid)
        by_me, me_blocked, _ = _get_block_sets(db, uid)
        blocked_any = by_me | me_blocked
        rows = db.fetchall("""
            SELECT p.id, p.content, p.image, p.media_id, p.media_type, p.visibility, p.is_reel, p.created_at, p.user_id,
                   u.username, u.avatar_version,
                   CASE WHEN u.avatar != '' THEN 1 ELSE 0 END AS has_av,
                   u.is_admin,
                   (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.id) AS likes,
                   (SELECT COUNT(*) FROM post_comments pc WHERE pc.post_id = p.id) AS comment_count,
                   CASE WHEN EXISTS (
                       SELECT 1 FROM post_likes pl WHERE pl.post_id = p.id AND pl.user_id = ?
                   ) THEN 1 ELSE 0 END AS liked_by_me
            FROM posts p
            JOIN users u ON p.user_id = u.id
            WHERE COALESCE(p.is_reel, 0) = ?
            ORDER BY p.id DESC LIMIT 60
        """, (uid, is_reel))
    finally:
        db.close()

    out = []
    for r in rows:
        vis = r.get('visibility') or 'public'
        author_id = r['user_id']
        if author_id != uid:
            if author_id in blocked_any:
                continue
            if vis == 'private':
                continue
            if vis == 'friends' and author_id not in friend_ids:
                continue
        m_url = f"/media/{r['media_id']}" if r.get('media_id') else (r.get('image') or '')
        m_type = r.get('media_type') or ('image' if m_url else '')
        out.append({
            'id': r['id'],
            'user_id': author_id,
            'username': r['username'],
            'avatar': avatar_url_for(author_id, r.get('avatar_version'), bool(r.get('has_av'))),
            'is_admin': bool(r['is_admin']),
            'content': r['content'],
            'image': m_url if m_type == 'image' else '',
            'media_url': m_url,
            'media_type': m_type,
            'visibility': vis,
            'is_reel': bool(r.get('is_reel')),
            'likes': int(r['likes'] or 0),
            'comment_count': int(r['comment_count'] or 0),
            'liked_by_me': bool(r['liked_by_me']),
            'created_at': r['created_at']
        })
    return jsonify(out)


@app.route('/api/posts', methods=['POST'])
@login_required
def create_post():
    data = request.get_json() or {}
    content = (data.get('content') or '').strip()
    image_b64 = data.get('image') or ''
    media_id = data.get('media_id')
    media_type = (data.get('media_type') or '').strip().lower()
    visibility = (data.get('visibility') or 'public').strip().lower()
    is_reel = 1 if data.get('is_reel') else 0

    if visibility not in ('public', 'friends', 'private'):
        visibility = 'public'
    if is_reel and (not media_id or media_type != 'video'):
        return jsonify({'error': 'Reels 必須上傳影片檔案'}), 400
    if not content and not image_b64 and not media_id:
        return jsonify({'error': '內容、圖片或影片不可皆為空'}), 400

    uid = session['user_id']
    db = get_db()
    try:
        # Convert legacy inline base64 image into fast cached media_files row automatically
        if not media_id and image_b64.startswith('data:image/') and ';base64,' in image_b64:
            hdr, b64_part = image_b64.split(';base64,', 1)
            mime = hdr.replace('data:', '').strip().lower()
            raw = base64.b64decode(b64_part)
            if len(raw) > MAX_MEDIA_UPLOAD_BYTES:
                return jsonify({'error': '圖片過大'}), 400
            media_id = _save_media_bytes(db, uid, raw, mime, 'image')
            media_type = 'image'
            image_b64 = ''

        post_id = db.insert_returning_id(
            'INSERT INTO posts (user_id, content, image, media_id, media_type, visibility, is_reel) VALUES (?, ?, ?, ?, ?, ?, ?)',
            (uid, content, image_b64, media_id, media_type, visibility, is_reel)
        )
        notified = _record_mentions(db, uid, content, post_id=post_id)
        db.commit()
    finally:
        db.close()

    for uname in notified:
        socketio.emit('mention_notification', {'post_id': post_id, 'is_reel': bool(is_reel)}, room=f'user_{uname}')

    return jsonify({'ok': True, 'id': post_id})


@app.route('/api/posts/<int:post_id>/visibility', methods=['POST'])
@login_required
def update_post_visibility(post_id):
    data = request.get_json() or {}
    vis = (data.get('visibility') or '').strip().lower()
    if vis not in ('public', 'friends', 'private'):
        return jsonify({'error': '無效的可見度設定'}), 400
    db = get_db()
    try:
        post = db.fetchone('SELECT user_id FROM posts WHERE id = ?', (post_id,))
        if not post:
            return jsonify({'error': '找不到貼文'}), 404
        if post['user_id'] != session['user_id']:
            return jsonify({'error': '只有作者可修改隱私設定'}), 403
        db.execute('UPDATE posts SET visibility = ? WHERE id = ?', (vis, post_id))
        db.commit()
    finally:
        db.close()
    return jsonify({'ok': True, 'visibility': vis})


@app.route('/api/posts/<int:post_id>/like', methods=['POST'])
@login_required
def toggle_like_post(post_id):
    uid = session['user_id']
    db = get_db()
    try:
        post = db.fetchone('SELECT id FROM posts WHERE id = ?', (post_id,))
        if not post:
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
    finally:
        db.close()
    return jsonify({'likes': likes_count, 'liked': liked})


@app.route('/api/posts/<int:post_id>', methods=['DELETE'])
@login_required
def delete_post(post_id):
    db = get_db()
    try:
        me = db.fetchone('SELECT is_admin FROM users WHERE id = ?', (session['user_id'],))
        post = db.fetchone('SELECT user_id, media_id FROM posts WHERE id = ?', (post_id,))
        if not post:
            return jsonify({'error': '找不到貼文'}), 404
        if post['user_id'] != session['user_id'] and not (me and me['is_admin']):
            return jsonify({'error': '無權限刪除此貼文'}), 403
        db.execute('DELETE FROM mentions WHERE post_id = ?', (post_id,))
        db.execute('DELETE FROM post_comments WHERE post_id = ?', (post_id,))
        db.execute('DELETE FROM post_likes WHERE post_id = ?', (post_id,))
        db.execute('DELETE FROM posts WHERE id = ?', (post_id,))
        if post.get('media_id'):
            db.execute('DELETE FROM media_files WHERE id = ?', (post['media_id'],))
            media_ram_cache.delete(post['media_id'])
        db.commit()
    finally:
        db.close()
    return jsonify({'ok': True})


# --- Post & Reel Comments (#9) ---
@app.route('/api/posts/<int:post_id>/comments', methods=['GET'])
@login_required
def get_comments(post_id):
    uid = session['user_id']
    db = get_db()
    try:
        by_me, me_blocked, _ = _get_block_sets(db, uid)
        blocked_any = by_me | me_blocked
        rows = db.fetchall("""
            SELECT c.id, c.post_id, c.user_id, c.content, c.created_at,
                   u.username, u.avatar_version,
                   CASE WHEN u.avatar != '' THEN 1 ELSE 0 END AS has_av,
                   u.is_admin
            FROM post_comments c
            JOIN users u ON c.user_id = u.id
            WHERE c.post_id = ?
            ORDER BY c.id ASC LIMIT 120
        """, (post_id,))
    finally:
        db.close()
    return jsonify([
        {
            'id': r['id'],
            'post_id': r['post_id'],
            'user_id': r['user_id'],
            'username': r['username'],
            'avatar': avatar_url_for(r['user_id'], r.get('avatar_version'), bool(r.get('has_av'))),
            'is_admin': bool(r['is_admin']),
            'content': r['content'],
            'created_at': r['created_at']
        }
        for r in rows if r['user_id'] not in blocked_any
    ])


@app.route('/api/posts/<int:post_id>/comments', methods=['POST'])
@login_required
def add_comment(post_id):
    data = request.get_json() or {}
    content = (data.get('content') or '').strip()
    if not content:
        return jsonify({'error': '留言不可為空'}), 400
    if len(content) > 600:
        return jsonify({'error': '留言最多 600 字'}), 400
    uid = session['user_id']
    db = get_db()
    try:
        post = db.fetchone('SELECT id, is_reel FROM posts WHERE id = ?', (post_id,))
        if not post:
            return jsonify({'error': '找不到貼文'}), 404
        cid = db.insert_returning_id(
            'INSERT INTO post_comments (post_id, user_id, content) VALUES (?, ?, ?)',
            (post_id, uid, content)
        )
        notified = _record_mentions(db, uid, content, post_id=post_id, comment_id=cid)
        db.commit()
        u = db.fetchone(
            "SELECT username, avatar_version, CASE WHEN avatar != '' THEN 1 ELSE 0 END AS has_av, is_admin FROM users WHERE id = ?",
            (uid,)
        )
        cnt_row = db.fetchone('SELECT COUNT(*) AS cnt FROM post_comments WHERE post_id = ?', (post_id,))
    finally:
        db.close()

    for uname in notified:
        socketio.emit('mention_notification', {'post_id': post_id, 'comment_id': cid}, room=f'user_{uname}')

    return jsonify({
        'comment': {
            'id': cid,
            'post_id': post_id,
            'user_id': uid,
            'username': u['username'],
            'avatar': avatar_url_for(uid, u.get('avatar_version'), bool(u.get('has_av'))),
            'is_admin': bool(u['is_admin']),
            'content': content,
            'created_at': datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        },
        'comment_count': int(cnt_row['cnt']) if cnt_row else 1
    })


@app.route('/api/comments/<int:comment_id>', methods=['DELETE'])
@login_required
def delete_comment(comment_id):
    uid = session['user_id']
    db = get_db()
    try:
        me = db.fetchone('SELECT is_admin FROM users WHERE id = ?', (uid,))
        c = db.fetchone('SELECT c.user_id, c.post_id, p.user_id AS post_owner FROM post_comments c JOIN posts p ON c.post_id = p.id WHERE c.id = ?', (comment_id,))
        if not c:
            return jsonify({'error': '找不到留言'}), 404
        if c['user_id'] != uid and c['post_owner'] != uid and not (me and me['is_admin']):
            return jsonify({'error': '無權限刪除此留言'}), 403
        db.execute('DELETE FROM mentions WHERE comment_id = ?', (comment_id,))
        db.execute('DELETE FROM post_comments WHERE id = ?', (comment_id,))
        db.commit()
        cnt_row = db.fetchone('SELECT COUNT(*) AS cnt FROM post_comments WHERE post_id = ?', (c['post_id'],))
    finally:
        db.close()
    return jsonify({'ok': True, 'comment_count': int(cnt_row['cnt']) if cnt_row else 0})


# ==============================================================================
# 24-HOUR STORIES (限時動態 #6)
# ==============================================================================
@app.route('/api/stories', methods=['GET'])
@login_required
def get_stories():
    uid = session['user_id']
    now_str = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    db = get_db()
    try:
        friend_ids = _get_friend_ids(db, uid)
        by_me, me_blocked, _ = _get_block_sets(db, uid)
        blocked_any = by_me | me_blocked
        rows = db.fetchall("""
            SELECT s.id, s.user_id, s.media_id, s.media_type, s.caption, s.visibility, s.created_at, s.expires_at,
                   u.username, u.avatar_version,
                   CASE WHEN u.avatar != '' THEN 1 ELSE 0 END AS has_av,
                   (SELECT COUNT(*) FROM story_views sv WHERE sv.story_id = s.id) AS view_count,
                   CASE WHEN EXISTS (
                       SELECT 1 FROM story_views sv WHERE sv.story_id = s.id AND sv.user_id = ?
                   ) THEN 1 ELSE 0 END AS viewed_by_me
            FROM stories s
            JOIN users u ON s.user_id = u.id
            WHERE s.expires_at > ?
            ORDER BY s.id ASC
        """, (uid, now_str))
    finally:
        db.close()

    groups = OrderedDict()
    for r in rows:
        author_id = r['user_id']
        vis = r.get('visibility') or 'public'
        if author_id != uid and author_id in blocked_any:
            continue
        if author_id != uid and vis == 'friends' and author_id not in friend_ids:
            continue
        if author_id != uid and vis == 'private':
            continue
        if author_id not in groups:
            groups[author_id] = {
                'user_id': author_id,
                'username': r['username'],
                'avatar': avatar_url_for(author_id, r.get('avatar_version'), bool(r.get('has_av'))),
                'has_unseen': False,
                'items': []
            }
        viewed = bool(r['viewed_by_me']) or (author_id == uid)
        if not viewed:
            groups[author_id]['has_unseen'] = True
        groups[author_id]['items'].append({
            'id': r['id'],
            'user_id': author_id,
            'username': r['username'],
            'media_url': f"/media/{r['media_id']}",
            'media_type': r['media_type'],
            'caption': r.get('caption') or '',
            'visibility': vis,
            'view_count': int(r['view_count'] or 0),
            'viewed_by_me': viewed,
            'created_at': r['created_at'],
            'expires_at': r['expires_at']
        })
    # Put current user's stories first, then unseen, then seen
    ordered = sorted(groups.values(), key=lambda g: (0 if g['user_id'] == uid else (1 if g['has_unseen'] else 2)))
    return jsonify(ordered)


@app.route('/api/stories', methods=['POST'])
@login_required
def create_story():
    data = request.get_json() or {}
    media_id = data.get('media_id')
    media_type = (data.get('media_type') or 'image').strip().lower()
    caption = (data.get('caption') or '').strip()[:240]
    visibility = (data.get('visibility') or 'public').strip().lower()
    if visibility not in ('public', 'friends'):
        visibility = 'public'
    if not media_id:
        return jsonify({'error': '限時動態需要上傳圖片或影片'}), 400
    exp_str = (datetime.utcnow() + timedelta(hours=24)).strftime('%Y-%m-%d %H:%M:%S')
    db = get_db()
    try:
        sid = db.insert_returning_id(
            'INSERT INTO stories (user_id, media_id, media_type, caption, visibility, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
            (session['user_id'], media_id, media_type, caption, visibility, exp_str)
        )
        db.commit()
    finally:
        db.close()
    return jsonify({'ok': True, 'id': sid})


@app.route('/api/stories/<int:story_id>/view', methods=['POST'])
@login_required
def view_story(story_id):
    db = get_db()
    try:
        if db.is_pg:
            db.execute(
                'INSERT INTO story_views (story_id, user_id) VALUES (?, ?) ON CONFLICT (story_id, user_id) DO NOTHING',
                (story_id, session['user_id'])
            )
        else:
            db.execute(
                'INSERT OR IGNORE INTO story_views (story_id, user_id) VALUES (?, ?)',
                (story_id, session['user_id'])
            )
        db.commit()
    finally:
        db.close()
    return jsonify({'ok': True})


@app.route('/api/stories/<int:story_id>', methods=['DELETE'])
@login_required
def delete_story(story_id):
    uid = session['user_id']
    db = get_db()
    try:
        me = db.fetchone('SELECT is_admin FROM users WHERE id = ?', (uid,))
        st = db.fetchone('SELECT user_id, media_id FROM stories WHERE id = ?', (story_id,))
        if not st:
            return jsonify({'error': '找不到限時動態'}), 404
        if st['user_id'] != uid and not (me and me['is_admin']):
            return jsonify({'error': '無權限刪除'}), 403
        db.execute('DELETE FROM story_views WHERE story_id = ?', (story_id,))
        db.execute('DELETE FROM stories WHERE id = ?', (story_id,))
        if st.get('media_id'):
            db.execute('DELETE FROM media_files WHERE id = ?', (st['media_id'],))
            media_ram_cache.delete(st['media_id'])
        db.commit()
    finally:
        db.close()
    return jsonify({'ok': True})


@app.route('/api/mentions/read', methods=['POST'])
@login_required
def mark_mentions_read():
    db = get_db()
    try:
        db.execute('UPDATE mentions SET is_read = 1 WHERE mentioned_user_id = ?', (session['user_id'],))
        db.commit()
    finally:
        db.close()
    return jsonify({'ok': True})


# ==============================================================================
# FRIENDS & ECDH PUBLIC KEYS
# ==============================================================================
@app.route('/api/friends', methods=['GET'])
@login_required
def get_friends():
    uid = session['user_id']
    db = get_db()
    try:
        accepted = db.fetchall("""
            SELECT u.id, u.username, u.avatar_version,
                   CASE WHEN u.avatar != '' THEN 1 ELSE 0 END AS has_av,
                   u.public_key, u.is_admin
            FROM friends f
            JOIN users u ON (CASE WHEN f.requester_id = ? THEN f.addressee_id ELSE f.requester_id END) = u.id
            WHERE (f.requester_id = ? OR f.addressee_id = ?) AND f.status = 'accepted'
        """, (uid, uid, uid))
        pending = db.fetchall("""
            SELECT f.id as req_id, u.id, u.username, u.avatar_version,
                   CASE WHEN u.avatar != '' THEN 1 ELSE 0 END AS has_av
            FROM friends f
            JOIN users u ON f.requester_id = u.id
            WHERE f.addressee_id = ? AND f.status = 'pending'
        """, (uid,))
    finally:
        db.close()

    return jsonify({
        'friends': sorted([
            {
                'id': r['id'], 'username': r['username'],
                'avatar': avatar_url_for(r['id'], r.get('avatar_version'), bool(r.get('has_av'))),
                'public_key': r['public_key'], 'is_admin': bool(r['is_admin']),
                'online': _is_user_online(r['id'])
            } for r in accepted
        ], key=lambda x: (0 if x['online'] else 1, x['username'].lower())),
        'pending': [
            {
                'req_id': r['req_id'], 'id': r['id'], 'username': r['username'],
                'avatar': avatar_url_for(r['id'], r.get('avatar_version'), bool(r.get('has_av')))
            } for r in pending
        ]
    })


@app.route('/api/friends/request', methods=['POST'])
@login_required
def request_friend():
    data = request.get_json() or {}
    target_name = (data.get('username') or '').strip()
    uid = session['user_id']
    db = get_db()
    try:
        target = db.fetchone('SELECT id FROM users WHERE username = ?', (target_name,))
        if not target:
            return jsonify({'error': '找不到此使用者'}), 404
        if target['id'] == uid:
            return jsonify({'error': '不能加自己為好友'}), 400
        if _is_blocked_pair(db, uid, target['id']):
            return jsonify({'error': '無法對此使用者送出好友邀請（已封鎖）'}), 403
        exists = db.fetchone("""
            SELECT id, status FROM friends
            WHERE (requester_id = ? AND addressee_id = ?) OR (requester_id = ? AND addressee_id = ?)
        """, (uid, target['id'], target['id'], uid))
        if exists:
            return jsonify({'error': '你們已經是好友或已送出邀請'}), 409
        db.execute("INSERT INTO friends (requester_id, addressee_id, status) VALUES (?, ?, 'pending')", (uid, target['id']))
        db.commit()
    finally:
        db.close()
    return jsonify({'ok': True})


@app.route('/api/friends/respond', methods=['POST'])
@login_required
def respond_friend():
    data = request.get_json() or {}
    req_id = data.get('req_id')
    action = data.get('action')
    db = get_db()
    try:
        if action == 'accept':
            db.execute("UPDATE friends SET status = 'accepted' WHERE id = ? AND addressee_id = ?", (req_id, session['user_id']))
        else:
            db.execute('DELETE FROM friends WHERE id = ? AND addressee_id = ?', (req_id, session['user_id']))
        db.commit()
    finally:
        db.close()
    return jsonify({'ok': True})


# ==============================================================================
# INTERNAL E2EE MAIL & NOTIFICATIONS
# ==============================================================================
@app.route('/api/users/lookup/<username>', methods=['GET'])
@login_required
def lookup_user(username):
    db = get_db()
    try:
        u = db.fetchone('SELECT id, username, public_key FROM users WHERE username = ?', (username,))
    finally:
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
    try:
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
    finally:
        db.close()
    db2 = get_db()
    try:
        by_me, _, _ = _get_block_sets(db2, uid)
    finally:
        db2.close()
    inbox = [m for m in inbox if m['sender_id'] not in by_me]
    return jsonify({'inbox': inbox, 'sent': sent})


@app.route('/api/mail', methods=['POST'])
@login_required
def send_mail():
    data = request.get_json() or {}
    recipient_id = data.get('recipient_id')
    db = get_db()
    try:
        if _is_blocked_pair(db, session['user_id'], recipient_id):
            return jsonify({'error': '無法寄信給此使用者（已封鎖）'}), 403
        db.execute("""
            INSERT INTO mails (sender_id, recipient_id, subject_cipher, subject_iv, body_cipher, body_iv)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            session['user_id'], recipient_id,
            data.get('subject_cipher'), data.get('subject_iv'),
            data.get('body_cipher'), data.get('body_iv')
        ))
        db.commit()
    finally:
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
    try:
        stats = db.fetchone("""
            SELECT
                (SELECT COUNT(*) FROM friends WHERE addressee_id = ? AND status = 'pending') AS pending_friends,
                (SELECT COALESCE(MAX(id), 0) FROM mails WHERE recipient_id = ?) AS latest_mail_id,
                (SELECT COUNT(*) FROM mails WHERE recipient_id = ? AND id > ?) AS unread_mails,
                (SELECT COUNT(*) FROM mentions WHERE mentioned_user_id = ? AND is_read = 0) AS unread_mentions
        """, (uid, uid, uid, since_mail_id, uid))
    finally:
        db.close()
    return jsonify({
        'pending_friends': int(stats['pending_friends'] or 0) if stats else 0,
        'latest_mail_id': int(stats['latest_mail_id'] or 0) if stats else 0,
        'unread_mails': int(stats['unread_mails'] or 0) if stats else 0,
        'unread_mentions': int(stats['unread_mentions'] or 0) if stats else 0
    })


# ==============================================================================
# REAL VISUAL ASSETS (HALLSTATT / DAVID / ATHENA / ATHENIAN IONIC COLUMN)
# ==============================================================================
@app.route('/api/site-assets', methods=['GET'])
def list_site_assets():
    return jsonify(_get_site_assets_manifest_cached())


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
            db.execute("""
                INSERT INTO site_assets (asset_key, mime_type, data_b64, version, updated_at)
                VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT (asset_key) DO UPDATE SET
                    mime_type = EXCLUDED.mime_type, data_b64 = EXCLUDED.data_b64,
                    version = EXCLUDED.version, updated_at = CURRENT_TIMESTAMP
            """, (key, mime_type, b64_payload, version))
        else:
            db.execute("""
                INSERT INTO site_assets (asset_key, mime_type, data_b64, version, updated_at)
                VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(asset_key) DO UPDATE SET
                    mime_type = excluded.mime_type, data_b64 = excluded.data_b64,
                    version = excluded.version, updated_at = CURRENT_TIMESTAMP
            """, (key, mime_type, b64_payload, version))
        db.commit()
    finally:
        db.close()

    with _asset_cache_lock:
        _asset_cache[key] = {'mime': mime_type, 'bytes': raw_bytes, 'version': version}
    ttl_cache.invalidate('site_assets_manifest')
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
    ttl_cache.invalidate('site_assets_manifest')
    return jsonify({'status': 'deleted', 'key': key})



# ==============================================================================
# PHASE 8: PERSONAL SETTINGS & BLOCK LIST (#12)
# ==============================================================================
@app.route('/api/settings', methods=['GET'])
@login_required
def get_settings():
    uid = session['user_id']
    db = get_db()
    try:
        settings = _get_user_settings(db, uid)
        blocked = db.fetchall("""
            SELECT u.id, u.username, u.avatar_version,
                   CASE WHEN u.avatar != '' THEN 1 ELSE 0 END AS has_av,
                   b.created_at
            FROM user_blocks b
            JOIN users u ON b.blocked_id = u.id
            WHERE b.blocker_id = ?
            ORDER BY b.created_at DESC
        """, (uid,))
    finally:
        db.close()
    return jsonify({
        'settings': settings,
        'blocked_users': [
            {
                'id': r['id'],
                'username': r['username'],
                'avatar': avatar_url_for(r['id'], r.get('avatar_version'), bool(r.get('has_av'))),
                'created_at': r['created_at']
            } for r in blocked
        ]
    })


@app.route('/api/settings', methods=['POST'])
@login_required
def update_settings():
    uid = session['user_id']
    data = request.get_json() or {}
    db = get_db()
    try:
        current = _get_user_settings(db, uid)
        old_show_online = current['show_online']
        for k in DEFAULT_USER_SETTINGS:
            if k in data:
                current[k] = bool(data[k])
        vals = (
            uid,
            1 if current['notify_enabled'] else 0,
            1 if current['notify_channels'] else 0,
            1 if current['notify_dm'] else 0,
            1 if current['notify_groups'] else 0,
            1 if current['notify_mail'] else 0,
            1 if current['notify_mentions'] else 0,
            1 if current['notify_sound'] else 0,
            1 if current['show_online'] else 0
        )
        if db.is_pg:
            db.execute("""
                INSERT INTO user_settings (
                    user_id, notify_enabled, notify_channels, notify_dm, notify_groups,
                    notify_mail, notify_mentions, notify_sound, show_online, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT (user_id) DO UPDATE SET
                    notify_enabled = EXCLUDED.notify_enabled,
                    notify_channels = EXCLUDED.notify_channels,
                    notify_dm = EXCLUDED.notify_dm,
                    notify_groups = EXCLUDED.notify_groups,
                    notify_mail = EXCLUDED.notify_mail,
                    notify_mentions = EXCLUDED.notify_mentions,
                    notify_sound = EXCLUDED.notify_sound,
                    show_online = EXCLUDED.show_online,
                    updated_at = CURRENT_TIMESTAMP
            """, vals)
        else:
            db.execute("""
                INSERT INTO user_settings (
                    user_id, notify_enabled, notify_channels, notify_dm, notify_groups,
                    notify_mail, notify_mentions, notify_sound, show_online, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(user_id) DO UPDATE SET
                    notify_enabled = excluded.notify_enabled,
                    notify_channels = excluded.notify_channels,
                    notify_dm = excluded.notify_dm,
                    notify_groups = excluded.notify_groups,
                    notify_mail = excluded.notify_mail,
                    notify_mentions = excluded.notify_mentions,
                    notify_sound = excluded.notify_sound,
                    show_online = excluded.show_online,
                    updated_at = CURRENT_TIMESTAMP
            """, vals)
        u = db.fetchone('SELECT username FROM users WHERE id = ?', (uid,))
        db.commit()
    finally:
        db.close()

    with _presence_lock:
        _user_stealth[uid] = not current['show_online']
        has_conn = bool(_user_sids.get(uid))
    if old_show_online != current['show_online'] and u and has_conn:
        _broadcast_presence_to_friends(uid, u['username'], current['show_online'])

    return jsonify({'ok': True, 'settings': current})


@app.route('/api/blocks', methods=['POST'])
@login_required
def block_user():
    uid = session['user_id']
    data = request.get_json() or {}
    target_name = (data.get('username') or '').strip()
    if not target_name:
        return jsonify({'error': '請輸入要封鎖的使用者名稱'}), 400
    db = get_db()
    try:
        target = db.fetchone('SELECT id, username FROM users WHERE username = ?', (target_name,))
        if not target:
            return jsonify({'error': '找不到此使用者'}), 404
        tid = target['id']
        if tid == uid:
            return jsonify({'error': '不能封鎖自己'}), 400
        if db.is_pg:
            db.execute(
                'INSERT INTO user_blocks (blocker_id, blocked_id) VALUES (?, ?) ON CONFLICT (blocker_id, blocked_id) DO NOTHING',
                (uid, tid)
            )
        else:
            db.execute(
                'INSERT OR IGNORE INTO user_blocks (blocker_id, blocked_id) VALUES (?, ?)',
                (uid, tid)
            )
        # Also remove any existing friendship or pending invitation between both users
        db.execute(
            'DELETE FROM friends WHERE (requester_id = ? AND addressee_id = ?) OR (requester_id = ? AND addressee_id = ?)',
            (uid, tid, tid, uid)
        )
        db.commit()
    finally:
        db.close()
    return jsonify({'ok': True, 'blocked_id': tid, 'blocked_username': target['username']})


@app.route('/api/blocks/<int:blocked_id>', methods=['DELETE'])
@login_required
def unblock_user(blocked_id):
    uid = session['user_id']
    db = get_db()
    try:
        db.execute('DELETE FROM user_blocks WHERE blocker_id = ? AND blocked_id = ?', (uid, blocked_id))
        db.commit()
    finally:
        db.close()
    return jsonify({'ok': True})


# ==============================================================================
# PHASE 8: CUSTOM MULTI-PERSON PRIVATE ENCRYPTED GROUPS (#15 + #11)
# ==============================================================================
@app.route('/api/groups', methods=['GET'])
@login_required
def list_my_groups():
    uid = session['user_id']
    db = get_db()
    try:
        groups = _fetch_user_groups(db, uid)
    finally:
        db.close()
    return jsonify(groups)


@app.route('/api/groups', methods=['POST'])
@login_required
def create_private_group():
    uid = session['user_id']
    data = request.get_json() or {}
    name = (data.get('name') or '').strip()[:36]
    description = (data.get('description') or '').strip()[:160]
    member_names = data.get('members') or []
    if len(name) < 1:
        return jsonify({'error': '群組名稱不可為空'}), 400
    if not isinstance(member_names, list):
        member_names = []

    gkey = _gen_aes256_b64()
    notified_users = []
    db = get_db()
    try:
        gid = db.insert_returning_id(
            'INSERT INTO private_groups (name, description, creator_id, group_key) VALUES (?, ?, ?, ?)',
            (name, description, uid, gkey)
        )
        db.execute(
            "INSERT INTO private_group_members (group_id, user_id, role) VALUES (?, ?, 'owner')",
            (gid, uid)
        )
        seen_ids = {uid}
        for uname in member_names[:30]:
            uname = str(uname or '').strip()
            if not uname:
                continue
            u = db.fetchone('SELECT id, username FROM users WHERE username = ?', (uname,))
            if not u or u['id'] in seen_ids:
                continue
            if _is_blocked_pair(db, uid, u['id']):
                continue
            seen_ids.add(u['id'])
            db.execute(
                "INSERT INTO private_group_members (group_id, user_id, role) VALUES (?, ?, 'member')",
                (gid, u['id'])
            )
            notified_users.append(u['username'])
        db.commit()
        groups = _fetch_user_groups(db, uid)
    finally:
        db.close()

    for uname in notified_users:
        socketio.emit('group_updated', {'group_id': gid, 'action': 'invited'}, room=f'user_{uname}')

    created = next((g for g in groups if g['id'] == gid), None)
    return jsonify({'ok': True, 'group': created})


@app.route('/api/groups/<int:group_id>/members', methods=['POST'])
@login_required
def add_group_member(group_id):
    uid = session['user_id']
    data = request.get_json() or {}
    target_name = (data.get('username') or '').strip()
    if not target_name:
        return jsonify({'error': '請輸入成員名稱'}), 400
    db = get_db()
    try:
        me = db.fetchone('SELECT role FROM private_group_members WHERE group_id = ? AND user_id = ?', (group_id, uid))
        if not me:
            return jsonify({'error': '你不是此私人群組成員'}), 403
        target = db.fetchone('SELECT id, username FROM users WHERE username = ?', (target_name,))
        if not target:
            return jsonify({'error': '找不到此使用者'}), 404
        if _is_blocked_pair(db, uid, target['id']):
            return jsonify({'error': '無法邀請此使用者（已封鎖）'}), 403
        exists = db.fetchone('SELECT 1 AS hit FROM private_group_members WHERE group_id = ? AND user_id = ?', (group_id, target['id']))
        if exists:
            return jsonify({'error': '該成員已在群組內'}), 409
        db.execute(
            "INSERT INTO private_group_members (group_id, user_id, role) VALUES (?, ?, 'member')",
            (group_id, target['id'])
        )
        db.commit()
        members = db.fetchall('SELECT u.username FROM private_group_members m JOIN users u ON m.user_id = u.id WHERE m.group_id = ?', (group_id,))
    finally:
        db.close()

    for m in members:
        socketio.emit('group_updated', {'group_id': group_id, 'action': 'member_added'}, room=f"user_{m['username']}")
    return jsonify({'ok': True})


@app.route('/api/groups/<int:group_id>/members/<int:target_id>', methods=['DELETE'])
@login_required
def remove_or_leave_group(group_id, target_id):
    uid = session['user_id']
    db = get_db()
    try:
        grp = db.fetchone('SELECT creator_id FROM private_groups WHERE id = ?', (group_id,))
        if not grp:
            return jsonify({'error': '找不到群組'}), 404
        is_owner = (grp['creator_id'] == uid)
        if target_id != uid and not is_owner:
            return jsonify({'error': '只有群組建立者可以移除成員'}), 403
        if target_id == grp['creator_id']:
            return jsonify({'error': '建立者請使用「解散群組」功能'}), 400
        members = db.fetchall('SELECT u.username FROM private_group_members m JOIN users u ON m.user_id = u.id WHERE m.group_id = ?', (group_id,))
        db.execute('DELETE FROM private_group_members WHERE group_id = ? AND user_id = ?', (group_id, target_id))
        db.commit()
    finally:
        db.close()

    for m in members:
        socketio.emit('group_updated', {'group_id': group_id, 'action': 'member_removed'}, room=f"user_{m['username']}")
    return jsonify({'ok': True})


@app.route('/api/groups/<int:group_id>', methods=['DELETE'])
@login_required
def delete_private_group(group_id):
    uid = session['user_id']
    db = get_db()
    try:
        grp = db.fetchone('SELECT creator_id FROM private_groups WHERE id = ?', (group_id,))
        if not grp:
            return jsonify({'error': '找不到群組'}), 404
        if grp['creator_id'] != uid:
            return jsonify({'error': '只有群組建立者可以解散群組'}), 403
        members = db.fetchall('SELECT u.username FROM private_group_members m JOIN users u ON m.user_id = u.id WHERE m.group_id = ?', (group_id,))
        db.execute('DELETE FROM private_group_members WHERE group_id = ?', (group_id,))
        db.execute('DELETE FROM private_groups WHERE id = ?', (group_id,))
        db.commit()
    finally:
        db.close()

    for m in members:
        socketio.emit('group_updated', {'group_id': group_id, 'action': 'deleted'}, room=f"user_{m['username']}")
    return jsonify({'ok': True})






# ==============================================================================
# PHASE 10: PERSISTENT E2EE CHAT HISTORY, TRACELESS RECALL, LIMITED-READ RAM,
#           CUSTOM GROUP BACKGROUNDS, TIME-LOCKED CAPSULES & CO-UNLOCK VAULTS
# ==============================================================================
_limited_lock = threading.Lock()
_limited_msgs = OrderedDict()  # msg_id -> {room, sender_id, ciphertext, iv, msg_type, max_reads, reads_left, readers, created_at}
_msg_owners_lock = threading.Lock()
_msg_owners = OrderedDict()    # msg_id -> {'sender_id': uid, 'room': room}


def _remember_msg_owner(msg_id: str, sender_id: int, room: str):
    if not msg_id or not sender_id:
        return
    with _msg_owners_lock:
        _msg_owners[msg_id] = {'sender_id': sender_id, 'room': room}
        _msg_owners.move_to_end(msg_id)
        while len(_msg_owners) > 4000:
            _msg_owners.popitem(last=False)


def _prune_limited_msgs_locked():
    cutoff = time.time() - 86400
    stale = [k for k, v in _limited_msgs.items() if v['created_at'] < cutoff or v['reads_left'] <= 0]
    for k in stale:
        _limited_msgs.pop(k, None)
    while len(_limited_msgs) > 800:
        _limited_msgs.popitem(last=False)


def _user_can_access_room(db, uid: int, room: str) -> bool:
    if not room:
        return False
    if room.startswith('dm_'):
        parts = room.split('_')
        if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
            return uid in (int(parts[1]), int(parts[2]))
        return False
    if room.startswith('grp_'):
        gid_str = room[4:]
        if gid_str.isdigit():
            row = db.fetchone(
                'SELECT 1 AS hit FROM private_group_members WHERE group_id = ? AND user_id = ?',
                (int(gid_str), uid)
            )
            return bool(row)
        return False
    return True


@app.route('/api/chat/history', methods=['GET'])
@login_required
def get_chat_history():
    uid = session['user_id']
    room = (request.args.get('room') or '').strip()
    try:
        since_id = int(request.args.get('since_id', 0) or 0)
    except (TypeError, ValueError):
        since_id = 0
    try:
        limit = min(80, max(10, int(request.args.get('limit', 60) or 60)))
    except (TypeError, ValueError):
        limit = 60

    db = get_db()
    try:
        if not _user_can_access_room(db, uid, room):
            return jsonify({'error': '無權限讀取此聊天室歷史'}), 403
        by_me, _, _ = _get_block_sets(db, uid)
        if since_id > 0:
            rows = db.fetchall("""
                SELECT m.id, m.msg_id, m.room, m.sender_id, m.sender_name, m.ciphertext, m.iv,
                       m.msg_type, m.is_dm, m.is_group, m.group_id, m.created_at,
                       u.avatar_version, CASE WHEN u.avatar != '' THEN 1 ELSE 0 END AS has_av
                FROM chat_messages m
                LEFT JOIN users u ON m.sender_id = u.id
                WHERE m.room = ? AND m.id > ?
                ORDER BY m.id ASC LIMIT ?
            """, (room, since_id, limit))
        else:
            rows = db.fetchall("""
                SELECT m.id, m.msg_id, m.room, m.sender_id, m.sender_name, m.ciphertext, m.iv,
                       m.msg_type, m.is_dm, m.is_group, m.group_id, m.created_at,
                       u.avatar_version, CASE WHEN u.avatar != '' THEN 1 ELSE 0 END AS has_av
                FROM chat_messages m
                LEFT JOIN users u ON m.sender_id = u.id
                WHERE m.room = ?
                ORDER BY m.id DESC LIMIT ?
            """, (room, limit))
            rows.reverse()
    finally:
        db.close()

    out = []
    for r in rows:
        if r['sender_id'] in by_me:
            continue
        out.append({
            'db_id': r['id'],
            'msg_id': r['msg_id'],
            'room': r['room'],
            'sender_id': r['sender_id'],
            'sender': r['sender_name'],
            'avatar': avatar_url_for(r['sender_id'], r.get('avatar_version'), bool(r.get('has_av'))),
            'ciphertext': r['ciphertext'],
            'iv': r['iv'],
            'msg_type': r['msg_type'],
            'ttl': 0,
            'is_dm': bool(r['is_dm']),
            'is_group': bool(r['is_group']),
            'group_id': r['group_id'],
            'is_roundtable': False,
            'created_at': r['created_at']
        })
    return jsonify({'room': room, 'messages': out})


@app.route('/api/chat/limited/<msg_id>/read', methods=['POST'])
@login_required
def read_limited_message(msg_id):
    uid = session['user_id']
    msg_id = (msg_id or '').strip()
    room_to_notify = None
    with _limited_lock:
        _prune_limited_msgs_locked()
        rec = _limited_msgs.get(msg_id)
        if not rec:
            return jsonify({'error': '此限量密件已達閱覽上限並自動銷毀'}), 410
        if uid in rec['readers']:
            return jsonify({'error': '你已經拆閱過此限量密件'}), 409
        if rec['reads_left'] <= 0:
            _limited_msgs.pop(msg_id, None)
            return jsonify({'error': '此限量密件已達閱覽上限並自動銷毀'}), 410
        rec['readers'].add(uid)
        rec['reads_left'] -= 1
        reads_left = rec['reads_left']
        max_reads = rec['max_reads']
        payload = {
            'msg_id': msg_id,
            'ciphertext': rec['ciphertext'],
            'iv': rec['iv'],
            'msg_type': rec['msg_type'],
            'reads_left': reads_left,
            'max_reads': max_reads,
            'destroyed': reads_left <= 0
        }
        room_to_notify = rec['room']
        if reads_left <= 0:
            _limited_msgs.pop(msg_id, None)

    if room_to_notify:
        socketio.emit('limited_msg_update', {
            'room': room_to_notify,
            'msg_id': msg_id,
            'reads_left': payload['reads_left'],
            'max_reads': payload['max_reads'],
            'destroyed': payload['destroyed']
        }, room=room_to_notify)
    return jsonify(payload)


# --- Custom Private Group Background ---
ALLOWED_GROUP_PRESETS = {'', 'default', 'obsidian-gold', 'hallstatt-night', 'marble-rose', 'emerald-vault'}


@app.route('/api/groups/<int:group_id>/background', methods=['POST'])
@login_required
def update_group_background(group_id):
    uid = session['user_id']
    data = request.get_json() or {}
    preset = (data.get('bg_preset') or '').strip()
    if preset not in ALLOWED_GROUP_PRESETS:
        preset = ''
    media_id = data.get('media_id')
    reset = bool(data.get('reset', False))
    try:
        bg_dim = max(20, min(88, int(data.get('bg_dim', 55))))
    except (TypeError, ValueError):
        bg_dim = 55

    db = get_db()
    try:
        mem = db.fetchone('SELECT role FROM private_group_members WHERE group_id = ? AND user_id = ?', (group_id, uid))
        if not mem:
            return jsonify({'error': '你不是此私人群組成員'}), 403
        grp = db.fetchone('SELECT bg_media_id FROM private_groups WHERE id = ?', (group_id,))
        if not grp:
            return jsonify({'error': '找不到群組'}), 404
        old_mid = grp.get('bg_media_id')

        if reset:
            new_mid = None
            preset = ''
            bg_dim = 55
        elif media_id:
            new_mid = int(media_id)
            preset = ''
        else:
            new_mid = None if preset else old_mid

        db.execute(
            'UPDATE private_groups SET bg_media_id = ?, bg_preset = ?, bg_dim = ? WHERE id = ?',
            (new_mid, preset, bg_dim, group_id)
        )
        if old_mid and old_mid != new_mid:
            db.execute('DELETE FROM media_files WHERE id = ?', (old_mid,))
            media_ram_cache.delete(old_mid)
        members = db.fetchall(
            'SELECT u.username FROM private_group_members m JOIN users u ON m.user_id = u.id WHERE m.group_id = ?',
            (group_id,)
        )
        db.commit()
    finally:
        db.close()

    for m in members:
        socketio.emit('group_updated', {'group_id': group_id, 'action': 'bg_updated'}, room=f"user_{m['username']}")
    return jsonify({
        'ok': True,
        'bg_url': f'/media/{new_mid}' if new_mid else '',
        'bg_preset': preset,
        'bg_dim': bg_dim
    })


# --- Time-Locked Encrypted Capsules (⏳ 跨時空加密時間膠囊) ---
def _parse_utc_dt(s):
    if isinstance(s, datetime):
        return s
    s = str(s or '').strip().replace('T', ' ').replace('Z', '')
    if '.' in s:
        s = s.split('.', 1)[0]
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M'):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


@app.route('/api/capsules', methods=['GET'])
@login_required
def list_time_capsules():
    uid = session['user_id']
    now_utc = datetime.utcnow()
    db = get_db()
    try:
        rows = db.fetchall("""
            SELECT c.*,
                   s.username AS sender_name, s.public_key AS sender_pub,
                   r.username AS recipient_name, r.public_key AS recipient_pub
            FROM time_capsules c
            JOIN users s ON c.sender_id = s.id
            JOIN users r ON c.recipient_id = r.id
            WHERE c.recipient_id = ? OR c.sender_id = ?
            ORDER BY c.unlock_at ASC, c.id DESC LIMIT 60
        """, (uid, uid))
    finally:
        db.close()

    out = []
    for row in rows:
        unlock_dt = _parse_utc_dt(row['unlock_at'])
        secs_left = int((unlock_dt - now_utc).total_seconds()) if unlock_dt else 0
        is_locked = secs_left > 0
        is_self = (row['sender_id'] == row['recipient_id'])
        is_sender = (row['sender_id'] == uid)
        peer_pub = row['recipient_pub'] if is_sender else row['sender_pub']
        item = {
            'id': row['id'],
            'title': row['title'],
            'sender_id': row['sender_id'],
            'sender_name': row['sender_name'],
            'recipient_id': row['recipient_id'],
            'recipient_name': row['recipient_name'],
            'is_self': is_self,
            'is_sender': is_sender,
            'peer_public_key': peer_pub,
            'unlock_at': row['unlock_at'],
            'created_at': row['created_at'],
            'opened_at': row.get('opened_at') or '',
            'locked': is_locked,
            'seconds_left': max(0, secs_left),
            'has_image': bool(row.get('image_cipher'))
        }
        if not is_locked:
            item['content_cipher'] = row['content_cipher']
            item['content_iv'] = row['content_iv']
            item['image_cipher'] = row.get('image_cipher') or ''
            item['image_iv'] = row.get('image_iv') or ''
        out.append(item)
    return jsonify(out)


@app.route('/api/capsules', methods=['POST'])
@login_required
def create_time_capsule():
    uid = session['user_id']
    data = request.get_json() or {}
    recipient_id = data.get('recipient_id')
    title = (data.get('title') or '神秘時間膠囊').strip()[:60] or '神秘時間膠囊'
    content_cipher = data.get('content_cipher') or ''
    content_iv = data.get('content_iv') or ''
    image_cipher = data.get('image_cipher') or ''
    image_iv = data.get('image_iv') or ''
    unlock_iso = (data.get('unlock_at_utc') or '').strip()

    if not recipient_id or not content_cipher or not content_iv:
        return jsonify({'error': '膠囊內容或收件人不完整'}), 400
    if len(image_cipher) > 1800000:
        return jsonify({'error': '膠囊圖片過大'}), 400

    unlock_dt = _parse_utc_dt(unlock_iso)
    if not unlock_dt:
        return jsonify({'error': '請選擇有效的解鎖日期與時間'}), 400
    if unlock_dt <= datetime.utcnow() + timedelta(seconds=10):
        return jsonify({'error': '解鎖時間必須在未來（至少 1 分鐘後）'}), 400

    unlock_str = unlock_dt.strftime('%Y-%m-%d %H:%M:%S')
    db = get_db()
    try:
        if int(recipient_id) != uid and _is_blocked_pair(db, uid, int(recipient_id)):
            return jsonify({'error': '無法寄送時間膠囊給此使用者（已封鎖）'}), 403
        cid = db.insert_returning_id("""
            INSERT INTO time_capsules (sender_id, recipient_id, title, content_cipher, content_iv, image_cipher, image_iv, unlock_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (uid, int(recipient_id), title, content_cipher, content_iv, image_cipher, image_iv, unlock_str))
        rec = db.fetchone('SELECT username FROM users WHERE id = ?', (int(recipient_id),))
        snd = db.fetchone('SELECT username FROM users WHERE id = ?', (uid,))
        db.commit()
    finally:
        db.close()

    if rec and int(recipient_id) != uid:
        socketio.emit('capsule_received', {
            'id': cid,
            'title': title,
            'sender': snd['username'] if snd else '',
            'unlock_at': unlock_str
        }, room=f"user_{rec['username']}")

    return jsonify({'ok': True, 'id': cid})


@app.route('/api/capsules/<int:capsule_id>/open', methods=['POST'])
@login_required
def mark_capsule_opened(capsule_id):
    uid = session['user_id']
    db = get_db()
    try:
        row = db.fetchone('SELECT recipient_id, sender_id, unlock_at, opened_at FROM time_capsules WHERE id = ?', (capsule_id,))
        if not row or uid not in (row['recipient_id'], row['sender_id']):
            return jsonify({'error': '找不到此時間膠囊'}), 404
        unlock_dt = _parse_utc_dt(row['unlock_at'])
        if unlock_dt and datetime.utcnow() < unlock_dt:
            return jsonify({'error': '尚未到達解鎖時間，封印無法開啟'}), 403
        if not row.get('opened_at') and uid == row['recipient_id']:
            db.execute('UPDATE time_capsules SET opened_at = CURRENT_TIMESTAMP WHERE id = ?', (capsule_id,))
            db.commit()
    finally:
        db.close()
    return jsonify({'ok': True})


@app.route('/api/capsules/<int:capsule_id>', methods=['DELETE'])
@login_required
def delete_time_capsule(capsule_id):
    uid = session['user_id']
    db = get_db()
    try:
        row = db.fetchone('SELECT sender_id, recipient_id FROM time_capsules WHERE id = ?', (capsule_id,))
        if not row or uid not in (row['sender_id'], row['recipient_id']):
            return jsonify({'error': '找不到此時間膠囊'}), 404
        db.execute('DELETE FROM time_capsules WHERE id = ?', (capsule_id,))
        db.commit()
    finally:
        db.close()
    return jsonify({'ok': True})


# --- Multi-Member Co-Unlock Key Vault (🔑 多人聯署金鑰保險庫) ---
def _serialize_group_vaults(db, group_id: int, uid: int):
    vaults = db.fetchall("""
        SELECT v.*, u.username AS creator_name
        FROM group_vaults v
        JOIN users u ON v.creator_id = u.id
        WHERE v.group_id = ?
        ORDER BY v.id DESC LIMIT 20
    """, (group_id,))
    if not vaults:
        return []
    vids = [v['id'] for v in vaults]
    ph = ','.join(['?'] * len(vids))
    key_rows = db.fetchall(f"""
        SELECT k.vault_id, k.user_id, u.username
        FROM group_vault_keys k
        JOIN users u ON k.user_id = u.id
        WHERE k.vault_id IN ({ph})
        ORDER BY k.inserted_at ASC
    """, tuple(vids))
    keys_by_vid = {vid: [] for vid in vids}
    for kr in key_rows:
        keys_by_vid[kr['vault_id']].append({'user_id': kr['user_id'], 'username': kr['username']})

    out = []
    for v in vaults:
        signers = keys_by_vid.get(v['id'], [])
        unlocked = bool(v['is_unlocked']) or (len(signers) >= int(v['required_keys']))
        item = {
            'id': v['id'],
            'group_id': v['group_id'],
            'creator_id': v['creator_id'],
            'creator_name': v['creator_name'],
            'title': v['title'],
            'required_keys': int(v['required_keys']),
            'signed_count': len(signers),
            'signers': [s['username'] for s in signers],
            'i_signed': any(s['user_id'] == uid for s in signers),
            'is_unlocked': unlocked,
            'has_image': bool(v.get('image_cipher')),
            'created_at': v['created_at'],
            'unlocked_at': v.get('unlocked_at') or ''
        }
        if unlocked:
            item['content_cipher'] = v['content_cipher']
            item['content_iv'] = v['content_iv']
            item['image_cipher'] = v.get('image_cipher') or ''
            item['image_iv'] = v.get('image_iv') or ''
        out.append(item)
    return out


@app.route('/api/groups/<int:group_id>/vaults', methods=['GET'])
@login_required
def list_group_vaults(group_id):
    uid = session['user_id']
    db = get_db()
    try:
        mem = db.fetchone('SELECT 1 AS hit FROM private_group_members WHERE group_id = ? AND user_id = ?', (group_id, uid))
        if not mem:
            return jsonify({'error': '你不是此群組成員'}), 403
        vaults = _serialize_group_vaults(db, group_id, uid)
    finally:
        db.close()
    return jsonify(vaults)


@app.route('/api/groups/<int:group_id>/vaults', methods=['POST'])
@login_required
def create_group_vault(group_id):
    uid = session['user_id']
    data = request.get_json() or {}
    title = (data.get('title') or '').strip()[:60]
    content_cipher = data.get('content_cipher') or ''
    content_iv = data.get('content_iv') or ''
    image_cipher = data.get('image_cipher') or ''
    image_iv = data.get('image_iv') or ''
    try:
        required_keys = max(2, min(10, int(data.get('required_keys', 2))))
    except (TypeError, ValueError):
        required_keys = 2

    if not title or not content_cipher or not content_iv:
        return jsonify({'error': '請填寫保險庫標題與機密內容'}), 400
    if len(image_cipher) > 1800000:
        return jsonify({'error': '保險庫圖片過大'}), 400

    db = get_db()
    try:
        mem = db.fetchone('SELECT 1 AS hit FROM private_group_members WHERE group_id = ? AND user_id = ?', (group_id, uid))
        if not mem:
            return jsonify({'error': '你不是此群組成員'}), 403
        cnt_row = db.fetchone('SELECT COUNT(*) AS cnt FROM private_group_members WHERE group_id = ?', (group_id,))
        mem_count = int(cnt_row['cnt']) if cnt_row else 1
        if mem_count < 2:
            required_keys = 1
        else:
            required_keys = min(required_keys, mem_count)

        vid = db.insert_returning_id("""
            INSERT INTO group_vaults (group_id, creator_id, title, content_cipher, content_iv, image_cipher, image_iv, required_keys, is_unlocked)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
        """, (group_id, uid, title, content_cipher, content_iv, image_cipher, image_iv, required_keys))
        if data.get('creator_auto_sign', True):
            db.execute('INSERT INTO group_vault_keys (vault_id, user_id) VALUES (?, ?)', (vid, uid))
            if required_keys <= 1:
                db.execute('UPDATE group_vaults SET is_unlocked = 1, unlocked_at = CURRENT_TIMESTAMP WHERE id = ?', (vid,))
        db.commit()
    finally:
        db.close()

    socketio.emit('vault_updated', {'group_id': group_id, 'vault_id': vid, 'action': 'created'}, room=f'grp_{group_id}')
    return jsonify({'ok': True, 'id': vid})


@app.route('/api/groups/<int:group_id>/vaults/<int:vault_id>/insert-key', methods=['POST'])
@login_required
def insert_vault_key(group_id, vault_id):
    uid = session['user_id']
    just_unlocked = False
    db = get_db()
    try:
        mem = db.fetchone('SELECT 1 AS hit FROM private_group_members WHERE group_id = ? AND user_id = ?', (group_id, uid))
        if not mem:
            return jsonify({'error': '你不是此群組成員'}), 403
        v = db.fetchone('SELECT id, required_keys, is_unlocked, title FROM group_vaults WHERE id = ? AND group_id = ?', (vault_id, group_id))
        if not v:
            return jsonify({'error': '找不到此保險庫'}), 404
        if db.is_pg:
            db.execute(
                'INSERT INTO group_vault_keys (vault_id, user_id) VALUES (?, ?) ON CONFLICT (vault_id, user_id) DO NOTHING',
                (vault_id, uid)
            )
        else:
            db.execute('INSERT OR IGNORE INTO group_vault_keys (vault_id, user_id) VALUES (?, ?)', (vault_id, uid))
        cnt_row = db.fetchone('SELECT COUNT(*) AS cnt FROM group_vault_keys WHERE vault_id = ?', (vault_id,))
        signed_cnt = int(cnt_row['cnt']) if cnt_row else 0
        if not v['is_unlocked'] and signed_cnt >= int(v['required_keys']):
            db.execute('UPDATE group_vaults SET is_unlocked = 1, unlocked_at = CURRENT_TIMESTAMP WHERE id = ?', (vault_id,))
            just_unlocked = True
        db.commit()
        vaults = _serialize_group_vaults(db, group_id, uid)
    finally:
        db.close()

    socketio.emit('vault_updated', {
        'group_id': group_id,
        'vault_id': vault_id,
        'action': 'unlocked' if just_unlocked else 'key_inserted',
        'just_unlocked': just_unlocked
    }, room=f'grp_{group_id}')
    return jsonify({'ok': True, 'just_unlocked': just_unlocked, 'vaults': vaults})


@app.route('/api/groups/<int:group_id>/vaults/<int:vault_id>', methods=['DELETE'])
@login_required
def delete_group_vault(group_id, vault_id):
    uid = session['user_id']
    db = get_db()
    try:
        grp = db.fetchone('SELECT creator_id FROM private_groups WHERE id = ?', (group_id,))
        v = db.fetchone('SELECT creator_id FROM group_vaults WHERE id = ? AND group_id = ?', (vault_id, group_id))
        if not v:
            return jsonify({'error': '找不到保險庫'}), 404
        if v['creator_id'] != uid and (not grp or grp['creator_id'] != uid):
            return jsonify({'error': '僅保險庫建立者或群組建立者可刪除'}), 403
        db.execute('DELETE FROM group_vault_keys WHERE vault_id = ?', (vault_id,))
        db.execute('DELETE FROM group_vaults WHERE id = ?', (vault_id,))
        db.commit()
    finally:
        db.close()

    socketio.emit('vault_updated', {'group_id': group_id, 'vault_id': vault_id, 'action': 'deleted'}, room=f'grp_{group_id}')
    return jsonify({'ok': True})


# ==============================================================================
# PHASE 9: ANONYMOUS ROUNDTABLE COUNCIL (匿名圓桌議會 — E2EE + 匿名投票)
# ==============================================================================
_roundtable_lock = threading.Lock()
_roundtables = {}  # room_name -> dict

ROUNDTABLE_PERSONAS = [
    ('黑曜石守望者', '🦅', '#E6CB90'),
    ('佛羅倫斯學者', '🦉', '#93C5FD'),
    ('銀月騎士', '⚔️', '#CBD5E1'),
    ('威尼斯煉金師', '🕯️', '#FDBA74'),
    ('雅典執政官', '🏛️', '#FDE68A'),
    ('亞歷山大書記官', '📜', '#D8B4FE'),
    ('羅馬法學家', '⚖️', '#A7F3D0'),
    ('黃金獅心衛', '🦁', '#FCD34D'),
    ('星象占星師', '🌙', '#C4B5FD'),
    ('秘庫守門人', '🗝️', '#F9A8D4'),
    ('假面劇作家', '🎭', '#FDA4AF'),
    ('航海製圖師', '🧭', '#67E8F9'),
    ('海洋領航者', '🔱', '#7DD3FC'),
    ('橄欖枝使者', '🕊️', '#BBF7D0'),
    ('德爾菲先知', '🏺', '#FED7AA'),
    ('斯巴達盾衛', '🛡️', '#FCA5A5'),
    ('凱撒策士', '👑', '#FDE047'),
    ('巴洛克樂師', '🎻', '#E9D5FF'),
    ('沙漏編年史官', '⏳', '#FDE68A'),
    ('鵝毛筆評論家', '🪶', '#BAE6FD'),
    ('普羅米修斯火種', '🔥', '#FB923C'),
    ('翡冷翠工匠', '💎', '#5EEAD4'),
    ('羅馬狼群斥候', '🐺', '#CBD5E1'),
    ('新紀元哲學家', '🌟', '#FEF08A'),
]


def _assign_rt_persona_locked(rt, uid, username=''):
    if uid in rt['participants']:
        if username and not rt['participants'][uid].get('username'):
            rt['participants'][uid]['username'] = username
        return rt['participants'][uid]
    used_aliases = {p['alias'] for p in rt['participants'].values()}
    available = [p for p in ROUNDTABLE_PERSONAS if p[0] not in used_aliases]
    if available:
        alias, emblem, color = secrets.choice(available)
    else:
        num = len(rt['participants']) + 1
        alias, emblem, color = (f'圓桌席位 #{num}', '🎭', '#E6CB90')
    persona = {
        'alias': alias,
        'emblem': emblem,
        'color': color,
        'username': username,
        'spoke': False
    }
    rt['participants'][uid] = persona
    return persona


def _serialize_rt_poll_locked(rt, requester_uid=None):
    if not rt.get('options'):
        return None
    counts = [0] * len(rt['options'])
    for opt_idx in rt['votes'].values():
        if 0 <= opt_idx < len(counts):
            counts[opt_idx] += 1
    total = sum(counts)
    opts = []
    for idx, text in enumerate(rt['options']):
        v = counts[idx]
        pct = round((v / total) * 100) if total > 0 else 0
        opts.append({'idx': idx, 'text': text, 'votes': v, 'pct': pct})
    return {
        'options': opts,
        'total_votes': total,
        'my_vote': rt['votes'].get(requester_uid) if requester_uid is not None else None
    }


def _serialize_rt_locked(rt, requester_uid=None, requester_username=''):
    my_persona = None
    if requester_uid is not None:
        p = _assign_rt_persona_locked(rt, requester_uid, requester_username)
        my_persona = {'alias': p['alias'], 'emblem': p['emblem'], 'color': p['color']}
    return {
        'active': True,
        'id': rt['id'],
        'room': rt['room'],
        'topic': rt['topic'],
        'host_id': rt['host_id'],
        'host_alias': rt['host_alias'],
        'allow_reveal': rt['allow_reveal'],
        'started_at': rt['started_at'],
        'participant_count': len(rt['participants']),
        'my_persona': my_persona,
        'poll': _serialize_rt_poll_locked(rt, requester_uid)
    }


@app.route('/api/roundtable/<path:room>', methods=['GET'])
def get_roundtable_status(room):
    room = (room or '').strip()
    uid = session.get('user_id')
    uname = ''
    if uid:
        db = get_db()
        try:
            u = db.fetchone('SELECT username FROM users WHERE id = ?', (uid,))
            uname = u['username'] if u else ''
        finally:
            db.close()
    with _roundtable_lock:
        rt = _roundtables.get(room)
        if not rt:
            return jsonify({'active': False, 'room': room})
        return jsonify(_serialize_rt_locked(rt, uid, uname))


@app.route('/api/roundtable/<path:room>/start', methods=['POST'])
@login_required
def start_roundtable(room):
    room = (room or '').strip()
    if not room:
        return jsonify({'error': '頻道名稱無效'}), 400
    data = request.get_json() or {}
    topic = (data.get('topic') or '').strip()[:120]
    if not topic:
        return jsonify({'error': '請輸入圓桌議會主題'}), 400
    raw_options = data.get('options') or []
    options = []
    if isinstance(raw_options, list):
        for o in raw_options:
            s = str(o or '').strip()[:60]
            if s:
                options.append(s)
    if len(options) == 1:
        return jsonify({'error': '若要啟用匿名投票，請至少填寫 2 個選項（或留空為純辯論）'}), 400
    options = options[:5]
    allow_reveal = bool(data.get('allow_reveal', False))

    uid = session['user_id']
    db = get_db()
    try:
        u = db.fetchone('SELECT username FROM users WHERE id = ?', (uid,))
        uname = u['username'] if u else ''
    finally:
        db.close()

    with _roundtable_lock:
        if room in _roundtables:
            return jsonify({'error': '此頻道已經有一場進行中的圓桌議會'}), 409
        rt = {
            'id': secrets.token_hex(6),
            'room': room,
            'topic': topic,
            'host_id': uid,
            'host_alias': '',
            'allow_reveal': allow_reveal,
            'started_at': time.strftime('%H:%M'),
            'options': options,
            'votes': {},
            'participants': {}
        }
        host_p = _assign_rt_persona_locked(rt, uid, uname)
        host_p['spoke'] = True
        rt['host_alias'] = host_p['alias']
        _roundtables[room] = rt
        public_payload = _serialize_rt_locked(rt, None)
        my_payload = _serialize_rt_locked(rt, uid, uname)

    socketio.emit('roundtable_started', public_payload, room=room)
    return jsonify(my_payload)


@app.route('/api/roundtable/<path:room>/vote', methods=['POST'])
@login_required
def vote_roundtable(room):
    room = (room or '').strip()
    data = request.get_json() or {}
    try:
        opt_idx = int(data.get('option_idx'))
    except (TypeError, ValueError):
        return jsonify({'error': '無效的投票選項'}), 400
    uid = session['user_id']
    db = get_db()
    try:
        u = db.fetchone('SELECT username FROM users WHERE id = ?', (uid,))
        uname = u['username'] if u else ''
    finally:
        db.close()

    with _roundtable_lock:
        rt = _roundtables.get(room)
        if not rt:
            return jsonify({'error': '目前沒有進行中的圓桌議會'}), 404
        if not rt['options'] or opt_idx < 0 or opt_idx >= len(rt['options']):
            return jsonify({'error': '投票選項超出範圍'}), 400
        _assign_rt_persona_locked(rt, uid, uname)
        rt['votes'][uid] = opt_idx
        public_poll = _serialize_rt_poll_locked(rt, None)
        my_poll = _serialize_rt_poll_locked(rt, uid)
        p_count = len(rt['participants'])

    socketio.emit('roundtable_poll_update', {
        'room': room,
        'poll': public_poll,
        'participant_count': p_count
    }, room=room)
    return jsonify({'ok': True, 'poll': my_poll, 'participant_count': p_count})


@app.route('/api/roundtable/<path:room>/end', methods=['POST'])
@login_required
def end_roundtable(room):
    room = (room or '').strip()
    data = request.get_json() or {}
    want_reveal = bool(data.get('reveal', False))
    uid = session['user_id']

    db = get_db()
    try:
        me = db.fetchone('SELECT is_admin FROM users WHERE id = ?', (uid,))
        is_admin = bool(me and me['is_admin'])
    finally:
        db.close()

    with _roundtable_lock:
        rt = _roundtables.get(room)
        if not rt:
            return jsonify({'error': '目前沒有進行中的圓桌議會'}), 404
        if rt['host_id'] != uid and not is_admin:
            return jsonify({'error': '僅議會發起人或帝國作者可結束圓桌議會'}), 403

        do_reveal = bool(want_reveal and rt['allow_reveal'])
        final_poll = _serialize_rt_poll_locked(rt, None)
        reveals = []
        if do_reveal:
            for p_uid, p in rt['participants'].items():
                if p.get('spoke') or p_uid == rt['host_id']:
                    reveals.append({
                        'alias': p['alias'],
                        'emblem': p['emblem'],
                        'color': p['color'],
                        'username': p.get('username') or f'成員#{p_uid}'
                    })
        summary = {
            'room': room,
            'topic': rt['topic'],
            'host_alias': rt['host_alias'],
            'revealed': do_reveal,
            'reveals': reveals,
            'poll': final_poll,
            'participant_count': len(rt['participants'])
        }
        _roundtables.pop(room, None)

    socketio.emit('roundtable_ended', summary, room=room)
    return jsonify({'ok': True, 'summary': summary})


# ==============================================================================
# SOCKET.IO BLIND RELAY & WEBRTC SIGNALING
# ==============================================================================
@socketio.on('register_user_socket')
def on_register_user(data):
    username = (data.get('username') or '').strip()
    uid = session.get('user_id')
    if not username:
        return
    join_room(f'user_{username}')
    db = get_db()
    try:
        if not uid:
            row = db.fetchone('SELECT id FROM users WHERE username = ?', (username,))
            uid = row['id'] if row else None
        if uid:
            settings = _get_user_settings(db, uid)
            show_online = settings.get('show_online', True)
            # Auto-join all accepted DM rooms & Private Group rooms so unread red badges work immediately!
            friend_ids = _get_friend_ids(db, uid)
            for fid in friend_ids:
                a, b = sorted((uid, fid))
                join_room(f'dm_{a}_{b}')
            grp_rows = db.fetchall('SELECT group_id FROM private_group_members WHERE user_id = ?', (uid,))
            for gr in grp_rows:
                join_room(f"grp_{gr['group_id']}")
    finally:
        db.close()

    if uid:
        sid = request.sid
        became_online = False
        with _presence_lock:
            _user_stealth[uid] = not show_online
            _sid_to_user[sid] = {'id': uid, 'username': username}
            sids = _user_sids.setdefault(uid, set())
            if not sids:
                became_online = True
            sids.add(sid)
        if became_online and show_online:
            _broadcast_presence_to_friends(uid, username, True)


@socketio.on('sync_user_rooms')
def on_sync_user_rooms():
    uid = session.get('user_id')
    if not uid:
        return
    db = get_db()
    try:
        for fid in _get_friend_ids(db, uid):
            a, b = sorted((uid, fid))
            join_room(f'dm_{a}_{b}')
        for gr in db.fetchall('SELECT group_id FROM private_group_members WHERE user_id = ?', (uid,)):
            join_room(f"grp_{gr['group_id']}")
    finally:
        db.close()


@socketio.on('disconnect')
def on_disconnect():
    sid = request.sid
    went_offline_user = None
    with _presence_lock:
        info = _sid_to_user.pop(sid, None)
        if info:
            uid = info['id']
            sids = _user_sids.get(uid)
            if sids:
                sids.discard(sid)
                if not sids:
                    _user_sids.pop(uid, None)
                    if not _user_stealth.get(uid, False):
                        went_offline_user = info
    if went_offline_user:
        _broadcast_presence_to_friends(went_offline_user['id'], went_offline_user['username'], False)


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
    try:
        max_reads = max(0, min(50, int(data.get('max_reads', 0) or 0)))
    except (TypeError, ValueError):
        max_reads = 0

    is_dm = bool(data.get('is_dm', False))
    is_group = bool(data.get('is_group', False))
    sender_name = data.get('sender', '匿名')
    avatar_val = data.get('avatar', '')
    msg_type = str(data.get('msg_type') or 'text')[:24]
    ciphertext = data.get('ciphertext') or ''
    iv = data.get('iv') or ''
    msg_id = str(data.get('msg_id') or f"m_{int(time.time()*1000)}_{secrets.token_hex(4)}")[:48]

    uid = session.get('user_id')
    if not uid:
        with _presence_lock:
            sinfo = _sid_to_user.get(request.sid)
            if sinfo:
                uid = sinfo.get('id')
                if not sender_name or sender_name == '匿名':
                    sender_name = sinfo.get('username', '匿名')

    payload = {
        'msg_id': msg_id,
        'room': room,
        'sender_id': uid,
        'sender': sender_name,
        'avatar': avatar_val,
        'ciphertext': ciphertext,
        'iv': iv,
        'msg_type': msg_type,
        'ttl': ttl,
        'max_reads': max_reads,
        'reads_left': max_reads,
        'is_limited': max_reads > 0,
        'is_dm': is_dm,
        'is_group': is_group,
        'group_id': data.get('group_id'),
        'is_roundtable': False
    }

    if not is_dm and not is_group:
        with _roundtable_lock:
            rt = _roundtables.get(room)
            if rt:
                key_uid = uid if uid is not None else f"sid_{request.sid}"
                persona = _assign_rt_persona_locked(rt, key_uid, sender_name)
                persona['spoke'] = True
                payload['sender'] = persona['alias']
                payload['avatar'] = ''
                payload['sender_id'] = None
                payload['is_roundtable'] = True
                payload['rt_emblem'] = persona['emblem']
                payload['rt_color'] = persona['color']
                payload['rt_session_id'] = rt['id']

    if uid:
        _remember_msg_owner(msg_id, uid, room)

    if max_reads > 0:
        with _limited_lock:
            _prune_limited_msgs_locked()
            _limited_msgs[msg_id] = {
                'room': room,
                'sender_id': uid,
                'ciphertext': ciphertext,
                'iv': iv,
                'msg_type': msg_type,
                'max_reads': max_reads,
                'reads_left': max_reads,
                'readers': set(),
                'created_at': time.time()
            }
        payload['ciphertext'] = ''
        payload['iv'] = ''
    elif ttl == 0 and not payload['is_roundtable'] and uid and ciphertext and iv:
        if len(ciphertext) <= 1800000:
            db = get_db()
            try:
                db_id = db.insert_returning_id("""
                    INSERT INTO chat_messages (msg_id, room, sender_id, sender_name, ciphertext, iv, msg_type, is_dm, is_group, group_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    msg_id, room, uid, sender_name, ciphertext, iv, msg_type,
                    1 if is_dm else 0, 1 if is_group else 0, data.get('group_id')
                ))
                db.commit()
                payload['db_id'] = db_id
            except Exception:
                db.rollback()
            finally:
                db.close()

    emit('encrypted_message', payload, room=room)


@socketio.on('recall_message')
def on_recall_message(data):
    room = str(data.get('room') or '').strip()
    msg_id = str(data.get('msg_id') or '').strip()
    if not room or not msg_id:
        return
    uid = session.get('user_id')
    if not uid:
        with _presence_lock:
            sinfo = _sid_to_user.get(request.sid)
            uid = sinfo.get('id') if sinfo else None
    if not uid:
        return

    allowed = False
    with _msg_owners_lock:
        owner_rec = _msg_owners.get(msg_id)
        if owner_rec and owner_rec['sender_id'] == uid and owner_rec['room'] == room:
            allowed = True
            _msg_owners.pop(msg_id, None)

    db = get_db()
    try:
        row = db.fetchone('SELECT sender_id, room FROM chat_messages WHERE msg_id = ?', (msg_id,))
        if row and row['sender_id'] == uid and row['room'] == room:
            allowed = True
            db.execute('DELETE FROM chat_messages WHERE msg_id = ? AND sender_id = ?', (msg_id, uid))
            db.commit()
    finally:
        db.close()

    with _limited_lock:
        rec = _limited_msgs.get(msg_id)
        if rec and rec.get('sender_id') == uid and rec.get('room') == room:
            allowed = True
            _limited_msgs.pop(msg_id, None)

    if allowed:
        emit('message_recalled', {'room': room, 'msg_id': msg_id}, room=room)


@socketio.on('webrtc_offer')
def on_webrtc_offer(data):
    target = data.get('target')
    caller_uid = session.get('user_id')
    if target:
        if caller_uid:
            db = get_db()
            try:
                trow = db.fetchone('SELECT id FROM users WHERE username = ?', (target,))
                if trow and _is_blocked_pair(db, caller_uid, trow['id']):
                    emit('webrtc_hangup', {'sender': target})
                    return
            finally:
                db.close()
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
        emit('webrtc_hangup', {'sender': data.get('sender')}, room=f'user_{target}')


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    socketio.run(app, host='0.0.0.0', port=port)
