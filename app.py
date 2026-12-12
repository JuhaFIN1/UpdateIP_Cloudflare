# UpdateIP - Copyright (c) 2026 BluexDEV Softwares. All rights reserved.
# https://github.com/JuhaFIN1/UpdateIP_Cloudflare

import os
import json
import logging
import re
import secrets
import shutil
import subprocess
import threading
import time
import random
import hashlib
from collections import deque
from datetime import datetime, timezone
from functools import wraps
from zoneinfo import ZoneInfo, available_timezones

import bcrypt
import requests
from flask import (Flask, render_template, request, redirect, url_for,
                   flash, session, jsonify, Response, stream_with_context)
from flask_apscheduler import APScheduler

from database import get_db, init_db, DB_PATH
from cloudflare_api import (verify_token, list_zones, list_dns_records,
                            get_public_ip, create_dns_record,
                            update_dns_record as cf_update_record,
                            delete_dns_record as cf_delete_record)
from updater import check_and_update_ip
from npm_api import get_npm_client, NpmClient
from unifi_api import get_unifi_client, clear_cached_client, UnifiClient
import unifi_policies
import discovery
import tailscale
import tailscale_local
import policy_wizard
import review

from config import APP_VERSION
import licensing as licence

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------
app = Flask(__name__)

# Cached result of the last GitHub update check (set by scheduled job)
_update_info = {'available': False, 'behind': 0, 'changes': '', 'checked_at': None}
def _load_secret_key():
    """Session key: from SECRET_KEY, else a key stored next to the app so that restarts and updates keep you signed in."""
    env = os.environ.get('SECRET_KEY')
    if env:
        return env
    path = os.path.join(os.path.abspath(os.path.dirname(__file__)), 'secret.key')
    try:
        with open(path, encoding='utf-8') as f:
            key = f.read().strip()
        if len(key) >= 32:
            return key
    except OSError:
        pass
    key = secrets.token_hex(32)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(key)
    except OSError:
        logging.getLogger(__name__).warning('Could not store the session key; you will be signed out on restart')
    return key


app.secret_key = _load_secret_key()
app.config['SCHEDULER_API_ENABLED'] = False
app.config['APP_VERSION'] = APP_VERSION

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s %(levelname)s %(name)s: %(message)s')
logger = logging.getLogger(__name__)

scheduler = APScheduler()


def apply_mdns_hostname(hostname):
    """Update avahi-daemon config and restart the service."""
    conf = '/etc/avahi/avahi-daemon.conf'
    try:
        with open(conf, 'r') as f:
            lines = f.readlines()
        new_lines = []
        in_server = False
        host_set = False
        for line in lines:
            if line.strip() == '[server]':
                in_server = True
                new_lines.append(line)
                continue
            if line.strip().startswith('[') and in_server:
                if not host_set:
                    new_lines.append(f'host-name={hostname}\n')
                    host_set = True
                in_server = False
            if in_server and line.lstrip().startswith(('host-name=', '#host-name=')):
                new_lines.append(f'host-name={hostname}\n')
                host_set = True
                continue
            new_lines.append(line)
        if not host_set:
            # Fallback: append to end
            new_lines.append(f'\n[server]\nhost-name={hostname}\n')
        with open(conf, 'w') as f:
            f.writelines(new_lines)
        subprocess.run(['systemctl', 'restart', 'avahi-daemon'],
                       capture_output=True, timeout=10)
        logger.info('mDNS hostname set to %s.local', hostname)
    except Exception as e:
        logger.error('Failed to apply mDNS hostname: %s', e)

# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------

def _licence_base():
    return get_setting('AUTH_SELAA_FI_BASE_URL', '') or licence.DEFAULT_BASE


def _licensed():
    return licence.is_valid(_licence_base())


# The default admin/admin login must be changed before anything else can be used.
_PASSWORD_OPEN = {'change_password', 'logout', 'static', 'login'}


@app.before_request
def password_gate():
    if session.get('must_change') and request.endpoint not in _PASSWORD_OPEN:
        return redirect(url_for('change_password'))
    return None


# Without a valid licence the whole app is locked except login and the licence page.
_LICENCE_OPEN = {'login', 'logout', 'static', 'change_password', 'licence_page', 'licence_start', 'licence_poll', 'licence_unlink'}


@app.before_request
def licence_gate():
    if request.endpoint in _LICENCE_OPEN or 'user_id' not in session:
        return None
    if _licensed():
        return None
    return redirect(url_for('licence_page'))


@app.after_request
def security_headers(resp):
    h = resp.headers
    h.setdefault('X-Content-Type-Options', 'nosniff')
    h.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    h.setdefault('X-Frame-Options', 'SAMEORIGIN')
    h.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()')
    # HSTS only when the visitor really uses HTTPS (e.g. behind Nginx Proxy Manager); plain-HTTP LAN use stays as is.
    if request.is_secure or request.headers.get('X-Forwarded-Proto', '').split(',')[0].strip() == 'https':
        h.setdefault('Strict-Transport-Security', 'max-age=31536000')
    return resp


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


def hash_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def check_password(password, hashed):
    return bcrypt.checkpw(password.encode(), hashed.encode())


# ---------------------------------------------------------------------------
# Bootstrap: create default admin user if none exists
# ---------------------------------------------------------------------------

def ensure_admin():
    db = get_db()
    user = db.execute('SELECT id FROM users LIMIT 1').fetchone()
    if not user:
        # Default login admin/admin; the password must be changed at the first login
        db.execute('INSERT INTO users (username, password_hash, must_change) VALUES (?, ?, 1)',
                   ('admin', hash_password('admin')))
        db.commit()
    db.close()

# ---------------------------------------------------------------------------
# Scheduler jobs
# ---------------------------------------------------------------------------

def _refresh_unifi_wans():
    """Refresh WAN IPs/ISP from UniFi into wan_interfaces, creating rows for WANs not seen before.
    Returns count of WANs found."""
    client = get_unifi_client()
    if not client or not client._ensure_logged_in():
        return 0
    wan_details = client.get_wan_details()
    if not wan_details:
        return 0
    db = get_db()
    for unifi_name, info in wan_details.items():
        ip = info.get('ip', '')
        isp = info.get('isp_name', '') or info.get('isp_org', '')
        existing = db.execute(
            'SELECT id FROM wan_interfaces WHERE unifi_wan_name = ?', (unifi_name,)
        ).fetchone()
        if existing:
            db.execute(
                'UPDATE wan_interfaces SET current_ip = ?, isp_name = ?, last_checked = CURRENT_TIMESTAMP WHERE id = ?',
                (ip, isp, existing['id']))
        else:
            display_name = f"{unifi_name} ({isp})" if isp else unifi_name
            db.execute(
                'INSERT INTO wan_interfaces (name, detect_method, unifi_wan_name, current_ip, isp_name) '
                'VALUES (?, ?, ?, ?, ?)',
                (display_name, 'unifi', unifi_name, ip, isp))
    db.commit()
    db.close()
    return len(wan_details)


def _sync_all_cloudflare_accounts():
    """Re-sync DNS records from all Cloudflare accounts. Returns count of accounts synced."""
    db = get_db()
    accounts = db.execute('SELECT id FROM cf_accounts').fetchall()
    db.close()
    for acc in accounts:
        _sync_account(acc['id'])
    return len(accounts)


def _check_npm_connection():
    """Verify NPM connectivity. Returns True if connected."""
    client = get_npm_client()
    return bool(client and client.test_connection())


def scheduled_unifi_sync():
    """Background job: refresh WAN IPs from UniFi, then check & update DNS."""
    with app.app_context():
        if not _licensed():
            logger.warning('Scheduled IP check skipped: no valid licence (link your LoginFI account in the app)')
            return
        updated = _refresh_unifi_wans()
        if updated:
            logger.info(f'UniFi sync: updated {updated} WAN(s)')

        # After refreshing WAN IPs, check for changes and update DNS
        logger.info('Scheduled IP check running')
        result = check_and_update_ip(force=False)
        logger.info(f'Scheduled update result: {result.get("message", "")}')


def scheduled_cloudflare_sync():
    """Background job: re-sync DNS records from all Cloudflare accounts."""
    with app.app_context():
        if not _licensed():
            return
        count = _sync_all_cloudflare_accounts()
        logger.info(f'Cloudflare sync: synced {count} account(s)')


def scheduled_npm_sync():
    """Background job: refresh NPM proxy host data."""
    with app.app_context():
        if _check_npm_connection():
            # Just verify connection is alive; NPM data is fetched live on page load
            logger.info('NPM sync: connection verified')


def scheduled_update_check():
    """Background job: check GitHub for app updates once every 24h."""
    global _update_info
    try:
        app_dir = os.path.abspath(os.path.dirname(__file__))
        subprocess.run(['git', 'fetch', 'origin', 'main'], cwd=app_dir,
                       capture_output=True, timeout=30)
        result = subprocess.run(
            ['git', 'rev-list', '--left-right', '--count', 'main...origin/main'],
            cwd=app_dir, capture_output=True, text=True, timeout=10)
        if result.returncode != 0:
            return
        parts = result.stdout.strip().split('\t')
        behind = int(parts[1]) if len(parts) == 2 else 0
        changes = ''
        if behind > 0:
            log_result = subprocess.run(
                ['git', 'log', '--oneline', 'main..origin/main'],
                cwd=app_dir, capture_output=True, text=True, timeout=10)
            changes = log_result.stdout.strip()
        _update_info = {
            'available': behind > 0,
            'behind': behind,
            'changes': changes,
            'checked_at': datetime.now(timezone.utc).isoformat()
        }
        if behind > 0:
            logger.info(f'Update check: {behind} new commit(s) available')
        else:
            logger.info('Update check: already up to date')
    except Exception as e:
        logger.warning(f'Update check failed: {e}')


def reschedule_job():
    db = get_db()
    row = db.execute('SELECT unifi_interval, cloudflare_interval, npm_interval FROM settings WHERE id = 1').fetchone()
    db.close()

    jobs = [
        ('unifi_sync', scheduled_unifi_sync, row['unifi_interval'] if row else 300),
        ('cloudflare_sync', scheduled_cloudflare_sync, row['cloudflare_interval'] if row else 3600),
        ('npm_sync', scheduled_npm_sync, row['npm_interval'] if row else 3600),
    ]

    for job_id, func, interval in jobs:
        if scheduler.get_job(job_id):
            scheduler.remove_job(job_id)
        scheduler.add_job(
            id=job_id,
            func=func,
            trigger='interval',
            seconds=interval,
            replace_existing=True
        )
        logger.info(f'Scheduler: {job_id} set to every {interval}s')

    # 24h GitHub update check
    if not scheduler.get_job('update_check'):
        scheduler.add_job(
            id='update_check',
            func=scheduled_update_check,
            trigger='interval',
            seconds=86400,
            replace_existing=True
        )
        # Also run immediately on startup (non-blocking)
        scheduler.add_job(
            id='update_check_initial',
            func=scheduled_update_check,
            trigger='date',
        )
        logger.info('Scheduler: update_check set to every 24h')

# ---------------------------------------------------------------------------
# Generic key/value app settings (auth.selaa.fi credentials, Telegram, etc.)
# ---------------------------------------------------------------------------

def get_setting(key, default=''):
    db = get_db()
    row = db.execute('SELECT value FROM app_settings WHERE key = ?', (key,)).fetchone()
    db.close()
    return row['value'] if row else default


def set_setting(key, value):
    db = get_db()
    db.execute('INSERT INTO app_settings (key, value) VALUES (?, ?) '
               'ON CONFLICT(key) DO UPDATE SET value = excluded.value', (key, value))
    db.commit()
    db.close()


# ---------------------------------------------------------------------------
# auth.selaa.fi (BluexDEV platform) integration
# ---------------------------------------------------------------------------
# Purely additive platform integration: nothing here may ever gate access to
# UpdateIP's own features or change existing DNS/Cloudflare/UniFi/NPM behavior.
# Every call is wrapped so failures are silently logged, never raised. Endpoint
# paths verified directly against auth-selaa-fi's own source (src/Routes/api.php,
# src/Controllers/AgentController.php, src/Controllers/SSOController.php) and
# cross-checked against the AdsOS-LXC reference retrofit (commit 03c60c0), which
# found two of the same endpoints live under /api/v1/agent/* rather than bare
# /api/v1/*, and that critical logs go to /api/v1/logs (plural), not /api/v1/log.

AUTH_SELAA_FI_SLUG = 'updateip'
AUTH_SELAA_FI_DEFAULT_BASE = 'https://auth.selaa.fi'


_AUTH_BACKOFF = {'fails': 0, 'until': 0.0}
_AUTH_BACKOFF_LOCK = threading.Lock()
AUTH_BACKOFF_BASE = 300      # s; doubles per consecutive failure
AUTH_BACKOFF_MAX = 86400     # 24 h


def _auth_backoff_remaining():
    with _AUTH_BACKOFF_LOCK:
        return max(0.0, _AUTH_BACKOFF['until'] - time.time())


def _auth_backoff_note(success):
    """Exponential backoff (max 24 h, +-20 % jitter) shared by every auth.selaa.fi call."""
    with _AUTH_BACKOFF_LOCK:
        if success:
            _AUTH_BACKOFF['fails'] = 0
            _AUTH_BACKOFF['until'] = 0.0
            return
        _AUTH_BACKOFF['fails'] = min(_AUTH_BACKOFF['fails'] + 1, 20)
        delay = min(AUTH_BACKOFF_MAX, AUTH_BACKOFF_BASE * (2 ** (_AUTH_BACKOFF['fails'] - 1)))
        _AUTH_BACKOFF['until'] = time.time() + delay * random.uniform(0.8, 1.2)


def _auth_selaa_api(method, path, **kwargs):
    """Shared HTTP helper for auth.selaa.fi platform API calls (X-API-Key auth).
    Returns (ok, data, status_code). Never raises. Makes no request while backing off."""
    try:
        api_key = get_setting('AUTH_SELAA_FI_API_KEY', '')
        if not api_key:
            return False, None, None
        if _auth_backoff_remaining() > 0:
            return False, None, None
        base_url = get_setting('AUTH_SELAA_FI_BASE_URL', '') or AUTH_SELAA_FI_DEFAULT_BASE
        url = base_url.rstrip('/') + path
        resp = requests.request(method, url, headers={'X-API-Key': api_key}, timeout=10, **kwargs)
        # 5xx / 403 / 429 = server unhappy or we are blocked: back off. Other 4xx are request errors.
        _auth_backoff_note(not (resp.status_code >= 500 or resp.status_code in (403, 429)))
        try:
            data = resp.json()
        except ValueError:
            data = None
        return resp.ok, data, resp.status_code
    except Exception as e:
        _auth_backoff_note(False)
        logger.warning('auth.selaa.fi API call failed (%s): %s', path, e)
        return False, None, None


# ─── 6. Heartbeat ────────────────────────────────────────────────────────
AUTH_DEFAULT_HEARTBEAT = 86400   # 1/day unless the server says otherwise (never shorter)
AUTH_VERSION_CHECK_SECONDS = 604800  # version/security lookups: 1/week


def _auth_stagger():
    """Permanent per-installation delay 0-6 h (Louhi traffic rule), generated once and stored."""
    try:
        v = get_setting('AUTH_SELAA_FI_STAGGER', '')
        if v == '':
            v = str(random.randint(0, 21600))
            set_setting('AUTH_SELAA_FI_STAGGER', v)
        return int(v)
    except Exception:
        return 0


def _auth_reschedule_heartbeat(server_seconds, failed=False, stagger=None):
    """Next heartbeat: the interval the auth server gave (default 1 day, never shorter) plus the
    installation's permanent stagger; while failing, the backoff."""
    try:
        secs = int(server_seconds) if server_seconds else AUTH_DEFAULT_HEARTBEAT
    except (TypeError, ValueError):
        secs = AUTH_DEFAULT_HEARTBEAT
    secs = max(secs, AUTH_DEFAULT_HEARTBEAT)
    try:
        secs += int(stagger) if stagger else _auth_stagger()
    except (TypeError, ValueError):
        secs += _auth_stagger()
    if failed:
        secs = max(secs, int(_auth_backoff_remaining()) + 60)
    try:
        scheduler.add_job(id='auth_selaa_heartbeat', func=_auth_selaa_heartbeat, trigger='interval',
                          seconds=secs, jitter=max(30, secs // 10), replace_existing=True)
    except Exception as e:
        logger.warning('auth.selaa.fi heartbeat reschedule skipped: %s', e)


def _auth_selaa_heartbeat():
    with app.app_context():
        try:
            metrics = {'agent_version': APP_VERSION}
            try:
                du = shutil.disk_usage('/')
                metrics['disk_used_gb'] = round((du.total - du.free) / (1024 ** 3), 1)
            except Exception:
                pass
            try:
                meminfo = {}
                with open('/proc/meminfo') as f:
                    for line in f:
                        k, v = line.split(':', 1)
                        meminfo[k] = int(v.strip().split()[0])  # kB
                if meminfo.get('MemTotal'):
                    metrics['memory_total_mb'] = round(meminfo['MemTotal'] / 1024)
                    metrics['memory_used_mb'] = round((meminfo['MemTotal'] - meminfo.get('MemAvailable', 0)) / 1024)
            except Exception:
                pass
            try:
                db = get_db()
                metrics['active_users'] = db.execute('SELECT COUNT(*) c FROM users').fetchone()['c']
                db.close()
            except Exception:
                pass
            ok, data, status = _auth_selaa_api('POST', '/api/v1/agent/heartbeat', data=metrics)
            if ok and data:
                set_setting('AUTH_SELAA_FI_HEARTBEAT_LAST', datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M'))
                _auth_reschedule_heartbeat(data.get('next_heartbeat_seconds'), stagger=data.get('stagger_seconds'))
                if data.get('commands_poll_seconds'):
                    set_setting('AUTH_SELAA_FI_COMMANDS_POLL_SECONDS', str(int(data['commands_poll_seconds'])))
                if data.get('pending_commands'):
                    _auth_selaa_poll_commands()
            else:
                _auth_reschedule_heartbeat(None, failed=True)
        except Exception as e:
            logger.warning('auth.selaa.fi heartbeat skipped: %s', e)


# ─── 7. Remote commands (rajattu whitelist) ──────────────────────────────
# Both handlers only wrap existing, already-manually-triggerable UpdateIP
# actions (the Settings "Check for updates" link and the dashboard "Force
# Update All" button) — no new capability is introduced, only remote
# triggerability of what an admin could already click. check_update never
# installs anything by itself; force_sync never touches system/network
# settings, only the same Cloudflare DNS push the manual button does.
def _auth_selaa_cmd_check_update():
    scheduled_update_check()
    return True, json.dumps(_update_info)


def _auth_selaa_cmd_force_sync():
    result = check_and_update_ip(force=True)
    return True, json.dumps(result)


_AUTH_SELAA_COMMAND_HANDLERS = {
    'check_update': _auth_selaa_cmd_check_update,
    'force_sync': _auth_selaa_cmd_force_sync,
}


def _auth_selaa_poll_commands():
    with app.app_context():
        try:
            ok, data, status = _auth_selaa_api('GET', '/api/v1/agent/commands')
            if not ok or not data:
                return
            for cmd in data.get('commands', []):
                cmd_id = cmd.get('id')
                cmd_name = cmd.get('command')
                handler = _AUTH_SELAA_COMMAND_HANDLERS.get(cmd_name)
                if handler is None:
                    _auth_selaa_api('POST', f'/api/v1/agent/commands/{cmd_id}/result',
                                     data={'status': 'error', 'error': f'unwhitelisted command: {cmd_name}'})
                    logger.warning('auth.selaa.fi: rejected unwhitelisted remote command "%s" (id=%s)', cmd_name, cmd_id)
                    continue
                try:
                    success, result_text = handler()
                    _auth_selaa_api('POST', f'/api/v1/agent/commands/{cmd_id}/result', data={
                        'status': 'success' if success else 'error',
                        'result': result_text if success else '',
                        'error': '' if success else result_text,
                    })
                    logger.info('auth.selaa.fi remote command "%s" (id=%s): success=%s', cmd_name, cmd_id, success)
                except Exception as e:
                    _auth_selaa_api('POST', f'/api/v1/agent/commands/{cmd_id}/result',
                                     data={'status': 'error', 'error': str(e)[:500]})
        except Exception as e:
            logger.warning('auth.selaa.fi command poll skipped: %s', e)


# ─── 9/10. Feature flags & config (mekanismi, fetch+cache) ───────────────
def _auth_selaa_fetch_flags():
    with app.app_context():
        try:
            ok, data, status = _auth_selaa_api('GET', '/api/v1/flags')
            if ok and data:
                set_setting('AUTH_SELAA_FI_FLAGS', json.dumps(data.get('flags', {})))
        except Exception as e:
            logger.warning('auth.selaa.fi flags fetch skipped: %s', e)


def _auth_selaa_fetch_config():
    with app.app_context():
        try:
            ok, data, status = _auth_selaa_api('GET', '/api/v1/config', params={'env': 'production'})
            if ok and data:
                set_setting('AUTH_SELAA_FI_CONFIG', json.dumps(data.get('config', {})))
        except Exception as e:
            logger.warning('auth.selaa.fi config fetch skipped: %s', e)


def _auth_selaa_flag(key, default=False):
    """Read a cached feature flag. Mechanism only — no flag is wired to behavior yet."""
    try:
        return json.loads(get_setting('AUTH_SELAA_FI_FLAGS', '') or '{}').get(key, default)
    except Exception:
        return default


def _auth_selaa_daily():
    """flags, config, notifications, changelog, announcements (+ version check) in one weekly job."""
    for fn in (_auth_selaa_fetch_flags, _auth_selaa_fetch_config, _auth_selaa_fetch_notifications,
               _auth_selaa_fetch_changelog, _auth_selaa_fetch_platform_announcements):
        if _auth_backoff_remaining() > 0:
            return
        fn()
    # version/security lookup: at most once a week
    try:
        last = float(get_setting('AUTH_SELAA_FI_VERSION_LAST', '') or 0)
    except ValueError:
        last = 0
    if time.time() - last >= AUTH_VERSION_CHECK_SECONDS and _auth_backoff_remaining() <= 0:
        set_setting('AUTH_SELAA_FI_VERSION_LAST', str(time.time()))
        _auth_selaa_version_check()


def _auth_selaa_cached(setting_key):
    """Read a cached auth.selaa.fi list (notifications/changelog/platform-announcements)."""
    try:
        return json.loads(get_setting(setting_key, '') or '[]')
    except Exception:
        return []


# ─── 11. Version check ────────────────────────────────────────────────────
# Parallel/informational only — does NOT replace the existing GitHub-based
# scheduled_update_check()/update_app() self-update mechanism.
def _auth_selaa_version_check():
    with app.app_context():
        try:
            ok, data, status = _auth_selaa_api('GET', '/api/v1/version/check', params={'current': APP_VERSION})
            if ok and data:
                set_setting('AUTH_SELAA_FI_VERSION_INFO', json.dumps(data))
                return data
        except Exception as e:
            logger.warning('auth.selaa.fi version check skipped: %s', e)
    return {}


# ─── 12/13/14. Sisäiset tiedotteet / Changelog / Platform-tiedotteet ─────
def _auth_selaa_fetch_notifications():
    with app.app_context():
        try:
            ok, data, status = _auth_selaa_api('GET', '/api/v1/notifications')
            if ok and data:
                set_setting('AUTH_SELAA_FI_NOTIFICATIONS', json.dumps(data.get('notifications', [])))
        except Exception as e:
            logger.warning('auth.selaa.fi notifications fetch skipped: %s', e)


def _auth_selaa_fetch_changelog():
    with app.app_context():
        try:
            ok, data, status = _auth_selaa_api('GET', '/api/v1/changelog', params={'limit': 10})
            if ok and data:
                set_setting('AUTH_SELAA_FI_CHANGELOG', json.dumps(data.get('entries', [])))
        except Exception as e:
            logger.warning('auth.selaa.fi changelog fetch skipped: %s', e)


def _auth_selaa_fetch_platform_announcements():
    with app.app_context():
        try:
            ok, data, status = _auth_selaa_api('GET', '/api/v1/platform-announcements', params={'limit': 50})
            if ok and data:
                set_setting('AUTH_SELAA_FI_PLATFORM_ANNOUNCEMENTS', json.dumps(data.get('announcements', [])))
        except Exception as e:
            logger.warning('auth.selaa.fi platform-announcements fetch skipped: %s', e)


# ─── 15/17. Piece-sync — DORMANT, not scheduled or called anywhere ───────
# current_version is null server-side for the whole SDK as of 2026-08-14 (known
# upstream gap, not ours to fix).
# Code is ready; do NOT register a scheduler job or call _auth_selaa_ack_piece
# until the SDK side is confirmed ready.
def _auth_selaa_fetch_pieces():
    with app.app_context():
        try:
            ok, data, status = _auth_selaa_api('GET', '/api/v1/agent/pieces')
            if ok and data:
                set_setting('AUTH_SELAA_FI_PIECES', json.dumps(data.get('pieces', [])))
        except Exception as e:
            logger.warning('auth.selaa.fi pieces fetch skipped: %s', e)


def _auth_selaa_ack_piece(slug, new_version=None, content_hash=None):
    if not new_version and not content_hash:
        raise ValueError('new_version or content_hash required')
    payload = {}
    if new_version:
        payload['new_version'] = new_version
    if content_hash:
        payload['content_hash'] = content_hash
    return _auth_selaa_api('POST', f'/api/v1/agent/pieces/{slug}/ack', data=payload)


# ─── 19. Telegram (code only; bot creation/linking is done by the operator) ───
def _auth_selaa_send_telegram(message):
    try:
        token = get_setting('TELEGRAM_BOT_TOKEN', '')
        chat_id = get_setting('TELEGRAM_CHAT_ID', '')
        if not token or not chat_id:
            return
        requests.post(f'https://api.telegram.org/bot{token}/sendMessage',
                       data={'chat_id': chat_id, 'text': message[:4000]}, timeout=10)
    except Exception as e:
        logger.warning('Telegram send skipped: %s', e)


# ─── 8. Virhe-/lokiviestit — forward ERROR+/CRITICAL log records ─────────
# Verified against auth-selaa-fi source: POST /api/v1/logs (plural), not
# /api/v1/log or /api/v1/agent/log. Runs in a background thread so a logging
# call anywhere in the request path is never slowed down by this.
_LOG_SENT = deque()          # timestamps of forwarded logs (max 10 per hour)
_LOG_SEEN = {}               # message hash -> last forwarded time (dedup 1 h)
_LOG_LOCK = threading.Lock()
LOG_MAX_PER_HOUR = 10


def _log_allowed(message):
    now = time.time()
    h = hashlib.sha1(message[:300].encode('utf-8', 'replace')).hexdigest()
    with _LOG_LOCK:
        while _LOG_SENT and now - _LOG_SENT[0] > 3600:
            _LOG_SENT.popleft()
        for k in [k for k, t in _LOG_SEEN.items() if now - t > 3600]:
            del _LOG_SEEN[k]
        if h in _LOG_SEEN or len(_LOG_SENT) >= LOG_MAX_PER_HOUR:
            return False
        _LOG_SEEN[h] = now
        _LOG_SENT.append(now)
        return True


class _AuthSelaaLogHandler(logging.Handler):
    def emit(self, record):
        if record.levelno < logging.ERROR:
            return
        if _auth_backoff_remaining() > 0:
            return
        try:
            message = self.format(record)
        except Exception:
            message = record.getMessage()
        if not _log_allowed(message):
            return
        context = json.dumps({'logger': record.name, 'module': record.module, 'line': record.lineno})

        def _send():
            with app.app_context():
                try:
                    _auth_selaa_api('POST', '/api/v1/logs', data={
                        'level': 'critical', 'message': message[:2000], 'context': context,
                    })
                    _auth_selaa_send_telegram(f'[UpdateIP] CRITICAL: {message[:500]}')
                except Exception:
                    pass

        threading.Thread(target=_send, daemon=True, name='auth-selaa-log').start()


def register_auth_selaa_jobs():
    """Register auth.selaa.fi platform scheduler jobs + log forwarder. Called once from create_app()."""
    if not any(isinstance(h, _AuthSelaaLogHandler) for h in logger.handlers):
        logger.addHandler(_AuthSelaaLogHandler())

    jobs = [
        ('auth_selaa_heartbeat', _auth_selaa_heartbeat, AUTH_DEFAULT_HEARTBEAT),
        ('auth_selaa_daily', _auth_selaa_daily, 604800),  # weekly (job id kept)
    ]
    try:
        scheduler.remove_job('auth_selaa_commands')   # replaced by heartbeat pending_commands
    except Exception:
        pass
    for job_id, func, interval in jobs:
        if not scheduler.get_job(job_id):
            scheduler.add_job(id=job_id, func=func, trigger='interval', seconds=interval + _auth_stagger(),
                              jitter=1800, replace_existing=True)
    logger.info('auth.selaa.fi: registered %d platform jobs', len(jobs))


# ---------------------------------------------------------------------------
# Routes: Auth
# ---------------------------------------------------------------------------

@app.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    if request.method == 'POST':
        new_pw = request.form.get('new_password', '')
        confirm = request.form.get('confirm_password', '')
        if len(new_pw) < 8:
            flash('The password must be at least 8 characters.', 'danger')
        elif new_pw.lower() == 'admin':
            flash('Choose a password other than "admin".', 'danger')
        elif new_pw != confirm:
            flash('The passwords do not match.', 'danger')
        else:
            db = get_db()
            db.execute('UPDATE users SET password_hash = ?, must_change = 0 WHERE id = ?',
                       (hash_password(new_pw), session['user_id']))
            db.commit()
            db.close()
            session['must_change'] = False
            flash('Password changed.', 'success')
            return redirect(url_for('dashboard'))
    return render_template('change_password.html')


# ─── Licence (free BluexDEV account + licence key; free for now, may become paid at any time) ───
@app.route('/licence')
@login_required
def licence_page():
    return render_template('licence.html', info=licence.status(_licence_base()))


@app.route('/licence/start', methods=['POST'])
@login_required
def licence_start():
    return jsonify(licence.start(_licence_base()))


@app.route('/licence/poll')
@login_required
def licence_poll():
    return jsonify({'result': licence.poll(_licence_base())})


@app.route('/licence/unlink', methods=['POST'])
@login_required
def licence_unlink():
    licence.unlink()
    return redirect(url_for('licence_page'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        db = get_db()
        user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        db.close()
        if user and check_password(password, user['password_hash']):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['must_change'] = bool(user['must_change'])
            return redirect(url_for('change_password' if user['must_change'] else 'dashboard'))
        flash('Invalid username or password', 'danger')
    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# ---------------------------------------------------------------------------
# Routes: Dashboard
# ---------------------------------------------------------------------------

@app.route('/')
@login_required
def dashboard():
    db = get_db()
    settings = db.execute('SELECT current_ip, update_interval FROM settings WHERE id = 1').fetchone()
    wans = db.execute('SELECT * FROM wan_interfaces ORDER BY name').fetchall()
    records = db.execute('''
        SELECT r.*, z.name as zone_name, a.name as account_name,
               COALESCE(NULLIF(w.nickname, ''), w.name) AS wan_name
        FROM cf_records r
        JOIN cf_zones z ON r.zone_id = z.id
        JOIN cf_accounts a ON r.account_id = a.id
        LEFT JOIN wan_interfaces w ON r.wan_id = w.id
        WHERE r.auto_update = 1
        ORDER BY a.name, z.name, r.name
    ''').fetchall()
    recent_logs = db.execute(
        'SELECT * FROM update_log ORDER BY updated_at DESC LIMIT 10'
    ).fetchall()
    db.close()
    return render_template('dashboard.html',
                           settings=settings,
                           wans=wans,
                           records=records,
                           recent_logs=recent_logs,
                           update_info=_update_info,
                           auth_selaa_notifications=_auth_selaa_cached('AUTH_SELAA_FI_NOTIFICATIONS'),
                           auth_selaa_changelog=_auth_selaa_cached('AUTH_SELAA_FI_CHANGELOG'),
                           auth_selaa_platform_announcements=_auth_selaa_cached('AUTH_SELAA_FI_PLATFORM_ANNOUNCEMENTS'))

# ---------------------------------------------------------------------------
# Routes: Accounts
# ---------------------------------------------------------------------------

@app.route('/accounts')
@login_required
def accounts():
    db = get_db()
    accs = db.execute('SELECT * FROM cf_accounts ORDER BY name').fetchall()
    unifi = db.execute('SELECT * FROM unifi_settings WHERE id = 1').fetchone()
    npm = db.execute('SELECT * FROM npm_settings WHERE id = 1').fetchone()
    db.close()
    # Check live connection status
    unifi_connected = False
    client = get_unifi_client()
    if client:
        unifi_connected = client.is_connected()
    npm_connected = False
    npm_client = get_npm_client()
    if npm_client:
        npm_connected = npm_client.test_connection()
    return render_template('accounts.html', accounts=accs, unifi=unifi,
                           unifi_connected=unifi_connected, npm=npm,
                           npm_connected=npm_connected)


@app.route('/accounts/add', methods=['POST'])
@login_required
def account_add():
    name = request.form.get('name', '').strip()
    token = request.form.get('api_token', '').strip()
    if not name or not token:
        flash('Name and API token are required', 'danger')
        return redirect(url_for('accounts'))

    if not verify_token(token):
        flash('Invalid Cloudflare API token', 'danger')
        return redirect(url_for('accounts'))

    db = get_db()
    db.execute('INSERT INTO cf_accounts (name, api_token) VALUES (?, ?)', (name, token))
    db.commit()
    account_id = db.execute('SELECT last_insert_rowid()').fetchone()[0]
    db.close()

    # Auto-fetch zones
    _sync_account(account_id)
    flash(f'Account "{name}" added and zones synced', 'success')
    return redirect(url_for('accounts'))


@app.route('/accounts/<int:account_id>/delete', methods=['POST'])
@login_required
def account_delete(account_id):
    db = get_db()
    db.execute('DELETE FROM cf_records WHERE account_id = ?', (account_id,))
    db.execute('DELETE FROM cf_zones WHERE account_id = ?', (account_id,))
    db.execute('DELETE FROM cf_accounts WHERE id = ?', (account_id,))
    db.commit()
    db.close()
    flash('Account deleted', 'success')
    return redirect(url_for('accounts'))


@app.route('/accounts/<int:account_id>/sync', methods=['POST'])
@login_required
def account_sync(account_id):
    _sync_account(account_id)
    flash('Zones and records synced', 'success')
    return redirect(url_for('records'))



# Consecutive-failure counters for Cloudflare sync, keyed by account_id / zone
# id. Reset to 0 on success; used to escalate a distinct alert (beyond the
# per-occurrence ERROR forwarded by _AuthSelaaLogHandler) once a zone/account
# has failed several sync cycles in a row, so a sustained outage or a revoked
# token isn't lost in routine hourly noise.
_CF_SYNC_FAIL_THRESHOLD = 3
_cf_account_fail_counts = {}
_cf_zone_fail_counts = {}


def _sync_account(account_id):
    db = get_db()
    acc = db.execute('SELECT * FROM cf_accounts WHERE id = ?', (account_id,)).fetchone()
    if not acc:
        db.close()
        return

    zones = list_zones(acc['api_token'])
    if zones is None:
        # Cloudflare API call failed — leave local records untouched rather
        # than treating "couldn't reach Cloudflare" as "zero zones exist".
        logger.error('Cloudflare sync aborted for account "%s": failed to list zones', acc['name'])
        fails = _cf_account_fail_counts.get(account_id, 0) + 1
        _cf_account_fail_counts[account_id] = fails
        if fails >= _CF_SYNC_FAIL_THRESHOLD and fails % _CF_SYNC_FAIL_THRESHOLD == 0:
            logger.error('Cloudflare sync for account "%s" has failed %d consecutive times '
                         '— check API token validity/permissions', acc['name'], fails)
        db.close()
        return
    _cf_account_fail_counts[account_id] = 0

    for z in zones:
        db.execute('''INSERT INTO cf_zones (id, account_id, name) VALUES (?, ?, ?)
                      ON CONFLICT(id) DO UPDATE SET account_id=excluded.account_id, name=excluded.name''',
                   (z['id'], account_id, z['name']))

        # Fetch ALL record types
        dns_records = list_dns_records(acc['api_token'], z['id'], record_type=None)
        if dns_records is None:
            # Same reasoning as above: an API failure is not evidence the
            # zone has no records, so skip this zone's cleanup this round.
            logger.error('Cloudflare sync skipped zone "%s": failed to list DNS records', z['name'])
            fails = _cf_zone_fail_counts.get(z['id'], 0) + 1
            _cf_zone_fail_counts[z['id']] = fails
            if fails >= _CF_SYNC_FAIL_THRESHOLD and fails % _CF_SYNC_FAIL_THRESHOLD == 0:
                logger.error('Cloudflare sync for zone "%s" has failed %d consecutive times '
                             '— check API token validity/permissions for this zone', z['name'], fails)
            continue
        _cf_zone_fail_counts[z['id']] = 0

        seen_ids = []
        for rec in dns_records:
            seen_ids.append(rec['id'])
            db.execute('''INSERT INTO cf_records
                          (id, zone_id, account_id, name, type, content, proxied)
                          VALUES (?, ?, ?, ?, ?, ?, ?)
                          ON CONFLICT(id) DO UPDATE SET
                            zone_id=excluded.zone_id, account_id=excluded.account_id,
                            name=excluded.name, type=excluded.type,
                            content=excluded.content, proxied=excluded.proxied''',
                       (rec['id'], z['id'], account_id, rec['name'], rec['type'],
                        rec['content'], 1 if rec.get('proxied') else 0))

        # Remove local records that no longer exist in Cloudflare for this zone
        if seen_ids:
            placeholders = ','.join('?' * len(seen_ids))
            db.execute(f'DELETE FROM cf_records WHERE zone_id = ? AND id NOT IN ({placeholders})',
                       (z['id'], *seen_ids))
        else:
            db.execute('DELETE FROM cf_records WHERE zone_id = ?', (z['id'],))
    db.commit()
    db.close()

# ---------------------------------------------------------------------------
# Routes: Records
# ---------------------------------------------------------------------------

@app.route('/records')
@login_required
def records():
    db = get_db()
    accs = db.execute('SELECT * FROM cf_accounts ORDER BY name').fetchall()
    wans = db.execute('SELECT * FROM wan_interfaces ORDER BY name').fetchall()
    zone_list = db.execute('''
        SELECT z.id, z.name, z.account_id, a.name as account_name
        FROM cf_zones z JOIN cf_accounts a ON z.account_id = a.id
        ORDER BY z.name
    ''').fetchall()
    recs = db.execute('''
        SELECT r.*, z.name as zone_name, a.name as account_name,
               COALESCE(NULLIF(w.nickname, ''), w.name) AS wan_name
        FROM cf_records r
        JOIN cf_zones z ON r.zone_id = z.id
        JOIN cf_accounts a ON r.account_id = a.id
        LEFT JOIN wan_interfaces w ON r.wan_id = w.id
        ORDER BY z.name, r.type, r.name
    ''').fetchall()
    # Group records by zone_name
    from collections import OrderedDict
    zones = OrderedDict()
    for r in recs:
        zn = r['zone_name']
        if zn not in zones:
            zones[zn] = []
        zones[zn].append(r)
    db.close()
    return render_template('records.html', zones=zones, accounts=accs, wans=wans, zone_list=zone_list)


@app.route('/records/toggle', methods=['POST'])
@login_required
def record_toggle():
    record_id = request.form.get('record_id', '')
    auto_update = 1 if request.form.get('auto_update') == '1' else 0
    wan_id = request.form.get('wan_id', '')
    wan_id_val = int(wan_id) if wan_id and wan_id != '0' else None
    db = get_db()
    db.execute('UPDATE cf_records SET auto_update = ?, wan_id = ? WHERE id = ?',
               (auto_update, wan_id_val, record_id))
    db.commit()
    db.close()
    return redirect(url_for('records'))


@app.route('/records/add', methods=['POST'])
@login_required
def record_add():
    zone_id = request.form.get('zone_id', '').strip()
    record_type = request.form.get('type', 'A').strip().upper()
    name = request.form.get('name', '').strip()
    content = request.form.get('content', '').strip()
    proxied = '1' in request.form.getlist('proxied')
    priority = request.form.get('priority', '').strip()
    priority_val = int(priority) if priority and record_type == 'MX' else None

    if not zone_id or not name or not content:
        flash('Zone, name, and value are required', 'danger')
        return redirect(url_for('records'))

    db = get_db()
    zone = db.execute('SELECT z.*, a.api_token FROM cf_zones z JOIN cf_accounts a ON z.account_id = a.id WHERE z.id = ?',
                       (zone_id,)).fetchone()
    if not zone:
        db.close()
        flash('Zone not found', 'danger')
        return redirect(url_for('records'))

    success, result = create_dns_record(
        zone['api_token'], zone_id, record_type, name, content,
        proxied=proxied, priority=priority_val
    )
    if success:
        rec = result  # Cloudflare returns the created record
        db.execute('''INSERT INTO cf_records (id, zone_id, account_id, name, type, content, proxied)
                      VALUES (?, ?, ?, ?, ?, ?, ?)
                      ON CONFLICT(id) DO UPDATE SET
                        name=excluded.name, type=excluded.type,
                        content=excluded.content, proxied=excluded.proxied''',
                   (rec['id'], zone_id, zone['account_id'], rec['name'], rec['type'],
                    rec['content'], 1 if rec.get('proxied') else 0))
        db.commit()
        flash(f'Record {rec["name"]} created', 'success')
    else:
        flash(f'Failed to create record: {result}', 'danger')
    db.close()
    return redirect(url_for('records'))


@app.route('/records/edit', methods=['POST'])
@login_required
def record_edit():
    record_id = request.form.get('record_id', '').strip()
    record_type = request.form.get('type', 'A').strip().upper()
    name = request.form.get('name', '').strip()
    content = request.form.get('content', '').strip()
    proxied = '1' in request.form.getlist('proxied')
    priority = request.form.get('priority', '').strip()
    priority_val = int(priority) if priority and record_type == 'MX' else None

    if not record_id or not name or not content:
        flash('Record ID, name, and value are required', 'danger')
        return redirect(url_for('records'))

    db = get_db()
    rec = db.execute('''
        SELECT r.*, a.api_token FROM cf_records r
        JOIN cf_accounts a ON r.account_id = a.id
        WHERE r.id = ?
    ''', (record_id,)).fetchone()
    if not rec:
        db.close()
        flash('Record not found', 'danger')
        return redirect(url_for('records'))

    success, msg = cf_update_record(
        rec['api_token'], rec['zone_id'], record_id, name, content,
        proxied=proxied, record_type=record_type, priority=priority_val
    )
    if success:
        db.execute('UPDATE cf_records SET name = ?, type = ?, content = ?, proxied = ? WHERE id = ?',
                   (name, record_type, content, 1 if proxied else 0, record_id))
        db.commit()
        flash(f'Record {name} updated', 'success')
    else:
        flash(f'Failed to update record: {msg}', 'danger')
    db.close()
    return redirect(url_for('records'))


@app.route('/records/delete', methods=['POST'])
@login_required
def record_delete():
    record_id = request.form.get('record_id', '').strip()
    confirm = request.form.get('confirm', '')
    if confirm != 'yes':
        flash('Delete not confirmed', 'warning')
        return redirect(url_for('records'))

    db = get_db()
    rec = db.execute('''
        SELECT r.*, a.api_token FROM cf_records r
        JOIN cf_accounts a ON r.account_id = a.id
        WHERE r.id = ?
    ''', (record_id,)).fetchone()
    if not rec:
        db.close()
        flash('Record not found', 'danger')
        return redirect(url_for('records'))

    success, msg = cf_delete_record(rec['api_token'], rec['zone_id'], record_id)
    if success:
        db.execute('DELETE FROM cf_records WHERE id = ?', (record_id,))
        db.commit()
        flash(f'Record {rec["name"]} deleted', 'success')
    else:
        flash(f'Failed to delete record: {msg}', 'danger')
    db.close()
    return redirect(url_for('records'))


# ---------------------------------------------------------------------------
# Routes: Manual / Force update
# ---------------------------------------------------------------------------

@app.route('/update', methods=['POST'])
@login_required
def manual_update():
    wan_count = _refresh_unifi_wans()
    cf_count = _sync_all_cloudflare_accounts()
    npm_ok = _check_npm_connection()
    result = check_and_update_ip(force=False)

    parts = []
    if wan_count:
        parts.append(f'{wan_count} WAN(s) refreshed')
    if cf_count:
        parts.append(f'{cf_count} Cloudflare account(s) synced')
    parts.append('NPM connected' if npm_ok else 'NPM not connected')
    parts.append(result['message'])
    message = '. '.join(parts)

    if result['success']:
        flash(message, 'success')
    else:
        flash(message, 'danger')
    return redirect(url_for('dashboard'))


@app.route('/force-update', methods=['POST'])
@login_required
def force_update():
    result = check_and_update_ip(force=True)
    if result['success']:
        flash(result['message'], 'success')
    else:
        flash(result['message'], 'danger')
    return redirect(url_for('dashboard'))

# ---------------------------------------------------------------------------
# Routes: Logs
# ---------------------------------------------------------------------------

@app.route('/logs')
@login_required
def logs():
    db = get_db()
    ip_logs = db.execute(
        'SELECT l.*, COALESCE(NULLIF(w.nickname, ""), w.name) AS wan_name FROM ip_log l '
        'LEFT JOIN wan_interfaces w ON l.wan_id = w.id '
        'ORDER BY l.changed_at DESC LIMIT 100'
    ).fetchall()
    update_logs = db.execute('SELECT * FROM update_log ORDER BY updated_at DESC LIMIT 200').fetchall()
    db.close()
    return render_template('logs.html', ip_logs=ip_logs, update_logs=update_logs)

# ---------------------------------------------------------------------------
# Routes: Settings
# ---------------------------------------------------------------------------

@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    db = get_db()
    if request.method == 'POST':
        action = request.form.get('action', '')

        if action == 'password':
            current = request.form.get('current_password', '')
            new_pw = request.form.get('new_password', '')
            confirm = request.form.get('confirm_password', '')
            user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
            if not check_password(current, user['password_hash']):
                flash('Current password is incorrect', 'danger')
            elif len(new_pw) < 4:
                flash('Password must be at least 4 characters', 'danger')
            elif new_pw != confirm:
                flash('Passwords do not match', 'danger')
            else:
                db.execute('UPDATE users SET password_hash = ? WHERE id = ?',
                           (hash_password(new_pw), session['user_id']))
                db.commit()
                flash('Password updated', 'success')

        elif action == 'sync_intervals':
            def _clamp(val, lo=60, hi=86400, default=300):
                try:
                    v = int(val)
                    return max(lo, min(hi, v))
                except (ValueError, TypeError):
                    return default
            unifi_int = _clamp(request.form.get('unifi_interval'), default=300)
            cf_int = _clamp(request.form.get('cloudflare_interval'), default=3600)
            npm_int = _clamp(request.form.get('npm_interval'), default=3600)
            db.execute('UPDATE settings SET unifi_interval = ?, cloudflare_interval = ?, npm_interval = ? WHERE id = 1',
                       (unifi_int, cf_int, npm_int))
            db.commit()
            flash('Sync intervals updated', 'success')
            reschedule_job()

        elif action == 'timezone':
            tz = request.form.get('timezone', 'UTC').strip()
            if tz not in available_timezones() and tz != 'UTC':
                flash('Invalid timezone selected', 'danger')
            else:
                db.execute('UPDATE settings SET timezone = ? WHERE id = 1', (tz,))
                db.commit()
                flash(f'Timezone set to {tz}', 'success')

        elif action == 'mdns':
            hostname = request.form.get('mdns_hostname', 'updateip').strip().lower()
            # Sanitise: allow only a-z, 0-9, hyphens; 1-63 chars
            if not re.match(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$', hostname):
                flash('Invalid hostname. Use lowercase letters, numbers, and hyphens (1-63 chars).', 'danger')
            else:
                db.execute('UPDATE settings SET mdns_hostname = ? WHERE id = 1', (hostname,))
                db.commit()
                apply_mdns_hostname(hostname)
                flash(f'mDNS hostname set to {hostname}.local', 'success')

        elif action == 'auth_selaa_fi':
            api_key = request.form.get('auth_selaa_api_key', '').strip()
            base_url = request.form.get('auth_selaa_base_url', '').strip()
            db.close()
            set_setting('AUTH_SELAA_FI_API_KEY', api_key)
            # API Secret is not used anywhere; clear any value left by older versions.
            set_setting('AUTH_SELAA_FI_API_SECRET', '')
            set_setting('AUTH_SELAA_FI_BASE_URL', base_url)
            flash('BluexDEV (auth.selaa.fi) credentials saved', 'success')
            return redirect(url_for('settings'))

        elif action == 'telegram':
            token = request.form.get('telegram_bot_token', '').strip()
            chat_id = request.form.get('telegram_chat_id', '').strip()
            db.close()
            set_setting('TELEGRAM_BOT_TOKEN', token)
            set_setting('TELEGRAM_CHAT_ID', chat_id)
            flash('Telegram settings saved', 'success')
            return redirect(url_for('settings'))

        db.close()
        return redirect(url_for('settings'))

    s = db.execute('SELECT * FROM settings WHERE id = 1').fetchone()
    wans = db.execute('SELECT * FROM wan_interfaces ORDER BY name').fetchall()
    db.close()
    timezones = sorted(available_timezones())
    return render_template('settings.html', settings=s, wans=wans, timezones=timezones,
                           auth_selaa_api_key=get_setting('AUTH_SELAA_FI_API_KEY', ''),
                           auth_selaa_base_url=get_setting('AUTH_SELAA_FI_BASE_URL', ''),
                           auth_selaa_heartbeat_last=get_setting('AUTH_SELAA_FI_HEARTBEAT_LAST', ''),
                           telegram_bot_token=get_setting('TELEGRAM_BOT_TOKEN', ''),
                           telegram_chat_id=get_setting('TELEGRAM_CHAT_ID', ''))


# ---------------------------------------------------------------------------
# Routes: Updates
# ---------------------------------------------------------------------------

APP_DIR = os.path.abspath(os.path.dirname(__file__))
VENV_PIP = os.path.join(APP_DIR, 'venv', 'bin', 'pip')


@app.route('/settings/check-update')
@login_required
def check_app_update():
    """Check if GitHub main branch has newer commits than local main."""
    try:
        # Fetch latest from origin without merging
        subprocess.run(['git', 'fetch', 'origin', 'main'], cwd=APP_DIR,
                       capture_output=True, timeout=30)
        # Count commits ahead/behind
        result = subprocess.run(
            ['git', 'rev-list', '--left-right', '--count', 'main...origin/main'],
            cwd=APP_DIR, capture_output=True, text=True, timeout=10)
        if result.returncode != 0:
            return jsonify({'available': False, 'error': 'Could not check updates'})
        parts = result.stdout.strip().split('\t')
        behind = int(parts[1]) if len(parts) == 2 else 0
        # Get log of new commits
        changes = ''
        if behind > 0:
            log_result = subprocess.run(
                ['git', 'log', '--oneline', 'main..origin/main'],
                cwd=APP_DIR, capture_output=True, text=True, timeout=10)
            changes = log_result.stdout.strip()
        return jsonify({
            'available': behind > 0,
            'behind': behind,
            'changes': changes,
            'current_version': APP_VERSION
        })
    except Exception as e:
        return jsonify({'available': False, 'error': str(e)})


@app.route('/settings/update-app')
@login_required
def update_app():
    """Pull latest from GitHub main, install deps, and restart the service."""
    def generate():
        yield 'data: Switching to main branch...\n\n'
        r = subprocess.run(['git', 'checkout', 'main'], cwd=APP_DIR,
                           capture_output=True, text=True, timeout=15)
        yield f'data: {r.stdout.strip()}\n\n'
        if r.returncode != 0:
            yield f'data: ERROR: {r.stderr.strip()}\n\n'
            yield 'data: [DONE]\n\n'
            return

        yield 'data: Pulling latest changes from GitHub...\n\n'
        r = subprocess.run(['git', 'pull', '--ff-only', 'origin', 'main'], cwd=APP_DIR,
                           capture_output=True, text=True, timeout=60)
        for line in (r.stdout + r.stderr).strip().splitlines():
            yield f'data: {line}\n\n'
        if r.returncode != 0:
            yield 'data: ERROR: Git pull failed\n\n'
            yield 'data: [DONE]\n\n'
            return

        yield 'data: Installing dependencies...\n\n'
        r = subprocess.run([VENV_PIP, 'install', '-r',
                           os.path.join(APP_DIR, 'requirements.txt')],
                           capture_output=True, text=True, timeout=120)
        for line in r.stdout.strip().splitlines():
            yield f'data: {line}\n\n'
        if r.returncode != 0:
            for line in r.stderr.strip().splitlines():
                yield f'data: ERROR: {line}\n\n'

        yield 'data: Restarting UpdateIP service...\n\n'
        subprocess.Popen(['systemctl', 'restart', 'updateip'],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        yield 'data: Update complete! Page will reload shortly.\n\n'
        yield 'data: [DONE]\n\n'

    return Response(stream_with_context(generate()),
                    mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache',
                             'X-Accel-Buffering': 'no'})


@app.route('/settings/system-update')
@login_required
def system_update():
    """Run apt update && apt upgrade -y and stream output."""
    def generate():
        yield 'data: Running apt update...\n\n'
        proc = subprocess.Popen(
            ['apt-get', 'update'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1)
        for line in proc.stdout:
            yield f'data: {line.rstrip()}\n\n'
        proc.wait()
        if proc.returncode != 0:
            yield f'data: apt update failed (exit {proc.returncode})\n\n'
            yield 'data: [DONE]\n\n'
            return

        yield 'data: \n\n'
        yield 'data: Running apt upgrade -y...\n\n'
        env = os.environ.copy()
        env['DEBIAN_FRONTEND'] = 'noninteractive'
        proc = subprocess.Popen(
            ['apt-get', 'upgrade', '-y'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1, env=env)
        for line in proc.stdout:
            yield f'data: {line.rstrip()}\n\n'
        proc.wait()
        if proc.returncode == 0:
            yield 'data: \n\n'
            yield 'data: System update completed successfully.\n\n'
        else:
            yield f'data: apt upgrade failed (exit {proc.returncode})\n\n'
        yield 'data: [DONE]\n\n'

    return Response(stream_with_context(generate()),
                    mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache',
                             'X-Accel-Buffering': 'no'})


# ---------------------------------------------------------------------------
# Routes: Backup / Restore
# ---------------------------------------------------------------------------

def _build_backup():
    """Collect all system data into a dict for backup."""
    db = get_db()
    s = db.execute('SELECT * FROM settings WHERE id = 1').fetchone()
    backup = {
        'version': 1,
        'created_at': datetime.now(timezone.utc).isoformat(),
        'settings': {
            'timezone': s['timezone'] if s else 'UTC',
            'mdns_hostname': s['mdns_hostname'] if s else 'updateip',
            'unifi_interval': s['unifi_interval'] if s else 300,
            'cloudflare_interval': s['cloudflare_interval'] if s else 3600,
            'npm_interval': s['npm_interval'] if s else 3600,
        },
        'cf_accounts': [dict(r) for r in db.execute(
            'SELECT id, name, api_token, created_at FROM cf_accounts ORDER BY name').fetchall()],
        'cf_zones': [dict(r) for r in db.execute(
            'SELECT id, account_id, name FROM cf_zones ORDER BY name').fetchall()],
        'cf_records': [dict(r) for r in db.execute(
            'SELECT id, zone_id, account_id, name, type, content, proxied, auto_update, wan_id FROM cf_records ORDER BY name').fetchall()],
        'wan_interfaces': [dict(r) for r in db.execute(
            'SELECT id, name, nickname, detect_method, static_ip, current_ip, unifi_wan_name, isp_name FROM wan_interfaces ORDER BY name').fetchall()],
        'unifi_settings': {},
        'npm_settings': {},
        'npm_proxy_hosts': [],
    }
    u = db.execute('SELECT url, username, password, site_name, verify_ssl FROM unifi_settings WHERE id = 1').fetchone()
    if u:
        backup['unifi_settings'] = dict(u)
    n = db.execute('SELECT url, email, password FROM npm_settings WHERE id = 1').fetchone()
    if n:
        backup['npm_settings'] = dict(n)
    db.close()
    # Fetch live NPM proxy hosts
    client = get_npm_client()
    if client and client.test_connection():
        hosts = client.list_proxy_hosts()
        for h in hosts:
            backup['npm_proxy_hosts'].append({
                'id': h.get('id'),
                'domain_names': h.get('domain_names', []),
                'forward_scheme': h.get('forward_scheme', 'http'),
                'forward_host': h.get('forward_host', ''),
                'forward_port': h.get('forward_port', 80),
                'certificate_id': h.get('certificate_id', 0),
                'ssl_forced': h.get('ssl_forced', 0),
                'block_exploits': h.get('block_exploits', 0),
                'caching_enabled': h.get('caching_enabled', 0),
                'allow_websocket_upgrade': h.get('allow_websocket_upgrade', 0),
                'http2_support': h.get('http2_support', 0),
                'hsts_enabled': h.get('hsts_enabled', 0),
                'hsts_subdomains': h.get('hsts_subdomains', 0),
                'enabled': h.get('enabled', 1),
                'access_list_id': h.get('access_list_id', 0),
                'advanced_config': h.get('advanced_config', ''),
                'locations': h.get('locations', []),
            })
    return backup


@app.route('/backup', methods=['POST'])
@login_required
def backup_download():
    backup = _build_backup()
    data = json.dumps(backup, indent=2, default=str)
    hostname = backup['settings'].get('mdns_hostname', 'updateip')
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f'{hostname}_backup_{ts}.json'
    from flask import Response
    return Response(
        data,
        mimetype='application/json',
        headers={'Content-Disposition': f'attachment; filename={filename}'}
    )


def _compare_section(label, backup_items, current_items, key_fn, compare_fields):
    """Compare backup items vs current. Returns list of dicts with status info."""
    current_map = {}
    for item in current_items:
        k = key_fn(item)
        current_map[k] = item

    results = []
    for bitem in backup_items:
        k = key_fn(bitem)
        entry = {'key': k, 'data': bitem, 'status': 'new', 'differences': []}
        if k in current_map:
            citem = current_map[k]
            diffs = []
            for field in compare_fields:
                bval = bitem.get(field, '')
                cval = citem.get(field, '') if isinstance(citem, dict) else (citem[field] if field in citem.keys() else '')
                if str(bval) != str(cval):
                    diffs.append({'field': field, 'backup': str(bval), 'current': str(cval)})
            if diffs:
                entry['status'] = 'different'
                entry['differences'] = diffs
            else:
                entry['status'] = 'identical'
        results.append(entry)
    return results


@app.route('/restore/preview', methods=['POST'])
@login_required
def restore_preview():
    f = request.files.get('backup_file')
    if not f or not f.filename:
        flash('No file uploaded', 'danger')
        return redirect(url_for('settings'))
    try:
        raw = f.read()
        backup = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        flash('Invalid backup file', 'danger')
        return redirect(url_for('settings'))

    if not isinstance(backup, dict) or 'version' not in backup:
        flash('Invalid backup format', 'danger')
        return redirect(url_for('settings'))

    db = get_db()
    preview = {}

    # Settings
    if backup.get('settings'):
        bs = backup['settings']
        cs = db.execute('SELECT * FROM settings WHERE id = 1').fetchone()
        s_diffs = []
        for field in ['timezone', 'mdns_hostname', 'unifi_interval', 'cloudflare_interval', 'npm_interval']:
            bval = str(bs.get(field, ''))
            cval = str(cs[field]) if cs and field in cs.keys() else ''
            if bval != cval:
                s_diffs.append({'field': field, 'backup': bval, 'current': cval})
        preview['settings'] = {
            'data': bs,
            'status': 'different' if s_diffs else 'identical',
            'differences': s_diffs,
        }

    # Cloudflare accounts
    if backup.get('cf_accounts'):
        cur = [dict(r) for r in db.execute('SELECT id, name, api_token, created_at FROM cf_accounts').fetchall()]
        preview['cf_accounts'] = _compare_section(
            'Cloudflare Accounts', backup['cf_accounts'], cur,
            key_fn=lambda x: str(x.get('name', '')),
            compare_fields=['name', 'api_token']
        )

    # Cloudflare zones
    if backup.get('cf_zones'):
        cur = [dict(r) for r in db.execute('SELECT id, account_id, name FROM cf_zones').fetchall()]
        preview['cf_zones'] = _compare_section(
            'Cloudflare Zones', backup['cf_zones'], cur,
            key_fn=lambda x: str(x.get('id', '')),
            compare_fields=['name', 'account_id']
        )

    # DNS records
    if backup.get('cf_records'):
        cur = [dict(r) for r in db.execute(
            'SELECT id, zone_id, account_id, name, type, content, proxied, auto_update, wan_id FROM cf_records').fetchall()]
        preview['cf_records'] = _compare_section(
            'DNS Records', backup['cf_records'], cur,
            key_fn=lambda x: str(x.get('id', '')),
            compare_fields=['name', 'type', 'content', 'proxied', 'auto_update']
        )

    # WAN interfaces
    if backup.get('wan_interfaces'):
        cur = [dict(r) for r in db.execute(
            'SELECT id, name, detect_method, static_ip, current_ip, unifi_wan_name, isp_name FROM wan_interfaces').fetchall()]
        preview['wan_interfaces'] = _compare_section(
            'WAN Interfaces', backup['wan_interfaces'], cur,
            key_fn=lambda x: str(x.get('name', '')),
            compare_fields=['name', 'detect_method', 'static_ip', 'unifi_wan_name']
        )

    # UniFi settings
    if backup.get('unifi_settings'):
        bu = backup['unifi_settings']
        cu = db.execute('SELECT url, username, password, site_name, verify_ssl FROM unifi_settings WHERE id = 1').fetchone()
        u_diffs = []
        for field in ['url', 'username', 'password', 'site_name', 'verify_ssl']:
            bval = str(bu.get(field, ''))
            cval = str(cu[field]) if cu and field in cu.keys() else ''
            if bval != cval:
                u_diffs.append({'field': field, 'backup': bval, 'current': cval})
        preview['unifi_settings'] = {
            'data': bu,
            'status': 'different' if u_diffs else 'identical',
            'differences': u_diffs,
        }

    # NPM settings
    if backup.get('npm_settings'):
        bn = backup['npm_settings']
        cn = db.execute('SELECT url, email, password FROM npm_settings WHERE id = 1').fetchone()
        n_diffs = []
        for field in ['url', 'email', 'password']:
            bval = str(bn.get(field, ''))
            cval = str(cn[field]) if cn and field in cn.keys() else ''
            if bval != cval:
                n_diffs.append({'field': field, 'backup': bval, 'current': cval})
        preview['npm_settings'] = {
            'data': bn,
            'status': 'different' if n_diffs else 'identical',
            'differences': n_diffs,
        }

    # NPM proxy hosts
    if backup.get('npm_proxy_hosts'):
        client = get_npm_client()
        current_hosts = []
        if client and client.test_connection():
            current_hosts = client.list_proxy_hosts()
        # Build map by domain list (sorted, joined)
        cur_map = {}
        for h in current_hosts:
            k = ','.join(sorted(h.get('domain_names', [])))
            cur_map[k] = h
        npm_results = []
        for bh in backup['npm_proxy_hosts']:
            k = ','.join(sorted(bh.get('domain_names', [])))
            entry = {'key': k, 'data': bh, 'status': 'new', 'differences': []}
            if k in cur_map:
                ch = cur_map[k]
                diffs = []
                for field in ['forward_scheme', 'forward_host', 'forward_port', 'ssl_forced',
                              'block_exploits', 'caching_enabled', 'allow_websocket_upgrade']:
                    bval = str(bh.get(field, ''))
                    cval = str(ch.get(field, ''))
                    if bval != cval:
                        diffs.append({'field': field, 'backup': bval, 'current': cval})
                entry['status'] = 'different' if diffs else 'identical'
                entry['differences'] = diffs
            npm_results.append(entry)
        preview['npm_proxy_hosts'] = npm_results

    db.close()

    # Store backup data in session for the apply step
    session['pending_restore'] = backup

    return render_template('restore.html', preview=preview, backup=backup)


@app.route('/restore/apply', methods=['POST'])
@login_required
def restore_apply():
    backup = session.pop('pending_restore', None)
    if not backup:
        flash('No pending restore data. Please upload the backup file again.', 'danger')
        return redirect(url_for('settings'))

    selected = request.form.getlist('sections')
    if not selected:
        flash('No sections selected for restore', 'warning')
        return redirect(url_for('settings'))

    db = get_db()
    restored = []

    if 'settings' in selected and backup.get('settings'):
        bs = backup['settings']
        db.execute('UPDATE settings SET timezone=?, mdns_hostname=?, unifi_interval=?, cloudflare_interval=?, npm_interval=? WHERE id=1',
                   (bs.get('timezone', 'UTC'), bs.get('mdns_hostname', 'updateip'),
                    bs.get('unifi_interval', 300), bs.get('cloudflare_interval', 3600),
                    bs.get('npm_interval', 3600)))
        if bs.get('mdns_hostname'):
            apply_mdns_hostname(bs['mdns_hostname'])
        restored.append('Settings')

    if 'cf_accounts' in selected and backup.get('cf_accounts'):
        for acc in backup['cf_accounts']:
            existing = db.execute('SELECT id FROM cf_accounts WHERE name = ?', (acc['name'],)).fetchone()
            if not existing:
                db.execute('INSERT INTO cf_accounts (name, api_token) VALUES (?, ?)',
                           (acc['name'], acc['api_token']))
            else:
                db.execute('UPDATE cf_accounts SET api_token = ? WHERE name = ?',
                           (acc['api_token'], acc['name']))
        restored.append('Cloudflare Accounts')

    if 'cf_zones' in selected and backup.get('cf_zones'):
        for z in backup['cf_zones']:
            db.execute('''INSERT INTO cf_zones (id, account_id, name) VALUES (?, ?, ?)
                          ON CONFLICT(id) DO UPDATE SET account_id=excluded.account_id, name=excluded.name''',
                       (z['id'], z['account_id'], z['name']))
        restored.append('Cloudflare Zones')

    if 'cf_records' in selected and backup.get('cf_records'):
        for rec in backup['cf_records']:
            db.execute('''INSERT INTO cf_records (id, zone_id, account_id, name, type, content, proxied, auto_update, wan_id)
                          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                          ON CONFLICT(id) DO UPDATE SET
                            zone_id=excluded.zone_id, account_id=excluded.account_id,
                            name=excluded.name, type=excluded.type,
                            content=excluded.content, proxied=excluded.proxied,
                            auto_update=excluded.auto_update, wan_id=excluded.wan_id''',
                       (rec['id'], rec['zone_id'], rec['account_id'], rec['name'],
                        rec['type'], rec['content'], rec.get('proxied', 0),
                        rec.get('auto_update', 0), rec.get('wan_id')))
        restored.append('DNS Records')

    if 'wan_interfaces' in selected and backup.get('wan_interfaces'):
        for w in backup['wan_interfaces']:
            existing = db.execute('SELECT id FROM wan_interfaces WHERE name = ?', (w['name'],)).fetchone()
            if not existing:
                db.execute('''INSERT INTO wan_interfaces (name, nickname, detect_method, static_ip, current_ip, unifi_wan_name, isp_name)
                              VALUES (?, ?, ?, ?, ?, ?, ?)''',
                           (w['name'], w.get('nickname', ''), w.get('detect_method', 'auto'), w.get('static_ip', ''),
                            w.get('current_ip', ''), w.get('unifi_wan_name', ''), w.get('isp_name', '')))
            else:
                db.execute('''UPDATE wan_interfaces SET nickname=?, detect_method=?, static_ip=?, unifi_wan_name=?, isp_name=?
                              WHERE name=?''',
                           (w.get('nickname', ''), w.get('detect_method', 'auto'), w.get('static_ip', ''),
                            w.get('unifi_wan_name', ''), w.get('isp_name', ''), w['name']))
        restored.append('WAN Interfaces')

    if 'unifi_settings' in selected and backup.get('unifi_settings'):
        bu = backup['unifi_settings']
        db.execute('UPDATE unifi_settings SET url=?, username=?, password=?, site_name=?, verify_ssl=? WHERE id=1',
                   (bu.get('url', ''), bu.get('username', ''), bu.get('password', ''),
                    bu.get('site_name', 'default'), bu.get('verify_ssl', 0)))
        restored.append('UniFi Settings')

    if 'npm_settings' in selected and backup.get('npm_settings'):
        bn = backup['npm_settings']
        db.execute('UPDATE npm_settings SET url=?, email=?, password=? WHERE id=1',
                   (bn.get('url', ''), bn.get('email', ''), bn.get('password', '')))
        restored.append('NPM Settings')

    db.commit()
    db.close()

    # NPM proxy hosts - restore via API
    if 'npm_proxy_hosts' in selected and backup.get('npm_proxy_hosts'):
        client = get_npm_client()
        if client and client.test_connection():
            existing = client.list_proxy_hosts()
            existing_map = {}
            for h in existing:
                k = ','.join(sorted(h.get('domain_names', [])))
                existing_map[k] = h
            npm_ok = 0
            npm_err = 0
            for bh in backup['npm_proxy_hosts']:
                k = ','.join(sorted(bh.get('domain_names', [])))
                payload = {
                    'domain_names': bh.get('domain_names', []),
                    'forward_scheme': bh.get('forward_scheme', 'http'),
                    'forward_host': bh.get('forward_host', ''),
                    'forward_port': bh.get('forward_port', 80),
                    'certificate_id': bh.get('certificate_id', 0),
                    'ssl_forced': bh.get('ssl_forced', 0),
                    'block_exploits': bh.get('block_exploits', 0),
                    'caching_enabled': bh.get('caching_enabled', 0),
                    'allow_websocket_upgrade': bh.get('allow_websocket_upgrade', 0),
                    'http2_support': bh.get('http2_support', 0),
                    'hsts_enabled': bh.get('hsts_enabled', 0),
                    'hsts_subdomains': bh.get('hsts_subdomains', 0),
                    'access_list_id': bh.get('access_list_id', 0),
                    'advanced_config': bh.get('advanced_config', ''),
                    'locations': bh.get('locations', []),
                    'meta': {'letsencrypt_agree': False, 'dns_challenge': False},
                }
                if k in existing_map:
                    ok, _ = client.update_proxy_host(existing_map[k]['id'], payload)
                else:
                    ok, _ = client.create_proxy_host(payload)
                if ok:
                    npm_ok += 1
                else:
                    npm_err += 1
            restored.append(f'NPM Proxy Hosts ({npm_ok} ok, {npm_err} errors)')
        else:
            restored.append('NPM Proxy Hosts (skipped — not connected)')

    if restored:
        reschedule_job()
        flash(f'Restored: {", ".join(restored)}', 'success')
    else:
        flash('Nothing was restored', 'info')
    return redirect(url_for('settings'))


# ---------------------------------------------------------------------------
# Routes: Nginx Proxy Manager
# ---------------------------------------------------------------------------

@app.route('/npm')
@login_required
def npm_hosts():
    client = get_npm_client()
    hosts = []
    connected = False
    if client:
        connected = client.test_connection()
        if connected:
            hosts = client.list_proxy_hosts()
    db = get_db()
    npm = db.execute('SELECT * FROM npm_settings WHERE id = 1').fetchone()
    db.close()
    return render_template('npm.html', hosts=hosts, npm=npm, connected=connected)


@app.route('/npm/settings', methods=['POST'])
@login_required
def npm_settings_save():
    url = request.form.get('url', '').strip().rstrip('/')
    email = request.form.get('email', '').strip()
    password = request.form.get('password', '')
    if not url or not email or not password:
        flash('All NPM connection fields are required', 'danger')
        return redirect(url_for('accounts'))
    # Test connection
    client = NpmClient(url, email, password)
    if not client.test_connection():
        flash('Could not connect to NPM. Check URL and credentials.', 'danger')
        return redirect(url_for('accounts'))
    db = get_db()
    db.execute('UPDATE npm_settings SET url = ?, email = ?, password = ? WHERE id = 1',
               (url, email, password))
    db.commit()
    db.close()
    flash('NPM connection saved and verified', 'success')
    return redirect(url_for('accounts'))


@app.route('/npm/add', methods=['GET', 'POST'])
@login_required
def npm_host_add():
    client = get_npm_client()
    if not client:
        flash('Configure NPM connection first', 'danger')
        return redirect(url_for('npm_hosts'))
    if request.method == 'POST':
        data = _build_proxy_host_data(request.form)
        success, result = client.create_proxy_host(data)
        if success:
            flash('Proxy host created', 'success')
            return redirect(url_for('npm_hosts'))
        else:
            flash(f'Failed: {result}', 'danger')
    certs = client.list_certificates()
    access_lists = client.list_access_lists()
    return render_template('npm_form.html', host=None, certs=certs,
                           access_lists=access_lists, action='Add')


@app.route('/npm/<int:host_id>/edit', methods=['GET', 'POST'])
@login_required
def npm_host_edit(host_id):
    client = get_npm_client()
    if not client:
        flash('Configure NPM connection first', 'danger')
        return redirect(url_for('npm_hosts'))
    if request.method == 'POST':
        data = _build_proxy_host_data(request.form)
        success, result = client.update_proxy_host(host_id, data)
        if success:
            flash('Proxy host updated', 'success')
            return redirect(url_for('npm_hosts'))
        else:
            flash(f'Failed: {result}', 'danger')
    host = client.get_proxy_host(host_id)
    if not host:
        flash('Proxy host not found', 'danger')
        return redirect(url_for('npm_hosts'))
    certs = client.list_certificates()
    access_lists = client.list_access_lists()
    return render_template('npm_form.html', host=host, certs=certs,
                           access_lists=access_lists, action='Edit')


@app.route('/npm/<int:host_id>/delete', methods=['POST'])
@login_required
def npm_host_delete(host_id):
    client = get_npm_client()
    if not client:
        flash('Configure NPM connection first', 'danger')
        return redirect(url_for('npm_hosts'))
    success, msg = client.delete_proxy_host(host_id)
    if success:
        flash('Proxy host deleted', 'success')
    else:
        flash(f'Delete failed: {msg}', 'danger')
    return redirect(url_for('npm_hosts'))


def _build_proxy_host_data(form):
    """Build NPM proxy host API payload from form data."""
    domain_names = [d.strip() for d in form.get('domain_names', '').split(',') if d.strip()]
    forward_port = int(form.get('forward_port', 80))
    data = {
        'domain_names': domain_names,
        'forward_scheme': form.get('forward_scheme', 'http'),
        'forward_host': form.get('forward_host', '').strip(),
        'forward_port': forward_port,
        'block_exploits': form.get('block_exploits') == 'on',
        'caching_enabled': form.get('caching_enabled') == 'on',
        'allow_websocket_upgrade': form.get('allow_websocket_upgrade') == 'on',
        'http2_support': form.get('http2_support') == 'on',
        'hsts_enabled': form.get('hsts_enabled') == 'on',
        'hsts_subdomains': form.get('hsts_subdomains') == 'on',
        'ssl_forced': form.get('ssl_forced') == 'on',
        'access_list_id': 0,
        'certificate_id': 0,
        'meta': {'letsencrypt_agree': False, 'dns_challenge': False},
        'advanced_config': form.get('advanced_config', ''),
        'locations': [],
    }
    cert_id = form.get('certificate_id', '0')
    if cert_id and cert_id != '0':
        data['certificate_id'] = int(cert_id)
    acl_id = form.get('access_list_id', '0')
    if acl_id and acl_id != '0':
        data['access_list_id'] = int(acl_id)
    return data


# ---------------------------------------------------------------------------
# API endpoint: current status (for AJAX refresh)
# ---------------------------------------------------------------------------

@app.route('/api/status')
@login_required
def api_status():
    db = get_db()
    settings = db.execute('SELECT current_ip, update_interval FROM settings WHERE id = 1').fetchone()
    wans = db.execute('SELECT id, name, current_ip, detect_method FROM wan_interfaces ORDER BY name').fetchall()
    records = db.execute('''
        SELECT r.name, r.content, r.last_status, r.last_updated,
               z.name as zone_name, COALESCE(NULLIF(w.nickname, ''), w.name) AS wan_name
        FROM cf_records r
        JOIN cf_zones z ON r.zone_id = z.id
        LEFT JOIN wan_interfaces w ON r.wan_id = w.id
        WHERE r.auto_update = 1
    ''').fetchall()
    db.close()
    return jsonify({
        'ip': settings['current_ip'] if settings else '',
        'interval': settings['update_interval'] if settings else 300,
        'wans': [dict(w) for w in wans],
        'records': [dict(r) for r in records]
    })


# ---------------------------------------------------------------------------
# Routes: WAN Interfaces
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Setup wizard: basics, Cloudflare, network discovery, device connections (test first, then save)
# ---------------------------------------------------------------------------
_WIZARD_OPEN = {'wizard', 'wizard_subnets', 'wizard_scan', 'wizard_scan_status', 'wizard_basics',
                'wizard_cloudflare', 'wizard_unifi', 'wizard_npm', 'wizard_finish', 'wizard_skip',
                'logout', 'static', 'login', 'change_password', 'licence_page', 'licence_start',
                'licence_poll', 'licence_unlink', 'tailscale_status', 'tailscale_test', 'tailscale_save',
                'tailscale_toggle', 'tailscale_devices', 'tailscale_dns', 'tailscale_dns_zones', 'tailscale_local_status',
                'tailscale_local_install', 'tailscale_local_login', 'tailscale_local_logout', 'tailscale_local_diag', 'wizard2', 'wizard2_data', 'wizard2_records',
                'wizard2_change', 'wizard2_delete', 'wizard2_nicknames', 'wizard2_review', 'wizard2_review_apply', 'wizard2_test', 'wizard2_run_update', 'wizard2_finish'}


@app.before_request
def wizard_gate():
    """After the password change and the licence, new installations start in the setup wizard."""
    if 'user_id' not in session or request.endpoint in _WIZARD_OPEN or session.get('must_change'):
        return None
    if get_setting('WIZARD_DONE', '') == '1':
        return None
    if not _licensed():
        return None
    return redirect(url_for('wizard'))


@app.route('/wizard')
@login_required
def wizard():
    db = get_db()
    s = db.execute('SELECT * FROM settings WHERE id = 1').fetchone()
    cf = db.execute('SELECT COUNT(*) AS n FROM cf_accounts').fetchone()['n']
    unifi = db.execute('SELECT url FROM unifi_settings WHERE id = 1').fetchone()
    npm = db.execute('SELECT url FROM npm_settings WHERE id = 1').fetchone()
    db.close()
    return render_template('wizard.html', ts_connected=bool(get_setting('TAILSCALE_API_KEY', '')),
                           timezones=sorted(available_timezones()),
                           settings=s, cf_count=cf, unifi_url=(unifi['url'] if unifi else ''),
                           npm_url=(npm['url'] if npm else ''))


@app.route('/wizard/subnets')
@login_required
def wizard_subnets():
    return jsonify({'subnets': discovery.local_subnets()})


@app.route('/wizard/scan', methods=['POST'])
@login_required
def wizard_scan():
    nets, bad = discovery.parse_subnets((request.get_json(silent=True) or {}).get('subnets', []))
    if not nets:
        return jsonify({'ok': False, 'rejected': bad,
                        'error': 'Add at least one private subnet (for example 192.168.1.0/24, at most 1024 addresses).'})
    return jsonify({'ok': discovery.scan.start(nets), 'rejected': bad})


@app.route('/wizard/scan/status')
@login_required
def wizard_scan_status():
    return jsonify(discovery.scan.status())


@app.route('/wizard/basics', methods=['POST'])
@login_required
def wizard_basics():
    d = request.get_json(silent=True) or {}
    tz = str(d.get('timezone', 'UTC')).strip()
    host = str(d.get('mdns_hostname', 'updateip')).strip().lower()
    if tz not in available_timezones() and tz != 'UTC':
        return jsonify({'ok': False, 'error': 'Invalid timezone.'})
    if not re.match(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$', host):
        return jsonify({'ok': False, 'error': 'Invalid hostname. Use lowercase letters, numbers and hyphens.'})

    def _clamp(val, default):
        try:
            return max(60, min(86400, int(val)))
        except (ValueError, TypeError):
            return default
    db = get_db()
    db.execute('UPDATE settings SET timezone = ?, mdns_hostname = ?, unifi_interval = ?, cloudflare_interval = ?, '
               'npm_interval = ? WHERE id = 1',
               (tz, host, _clamp(d.get('unifi_interval'), 300), _clamp(d.get('cloudflare_interval'), 3600),
                _clamp(d.get('npm_interval'), 3600)))
    db.commit()
    db.close()
    apply_mdns_hostname(host)
    reschedule_job()
    return jsonify({'ok': True})


@app.route('/wizard/cloudflare', methods=['POST'])
@login_required
def wizard_cloudflare():
    d = request.get_json(silent=True) or {}
    name = str(d.get('name', '')).strip() or 'Cloudflare'
    token = str(d.get('api_token', '')).strip()
    if not token:
        return jsonify({'ok': False, 'error': 'Paste your Cloudflare API token.'})
    if not verify_token(token):
        return jsonify({'ok': False, 'error': 'Cloudflare does not accept this token. Check the token and its permissions.'})
    if not d.get('save'):
        return jsonify({'ok': True, 'saved': False})
    db = get_db()
    db.execute('INSERT INTO cf_accounts (name, api_token) VALUES (?, ?)', (name, token))
    db.commit()
    account_id = db.execute('SELECT last_insert_rowid()').fetchone()[0]
    db.close()
    _sync_account(account_id)
    db = get_db()
    zones = db.execute('SELECT COUNT(*) AS n FROM cf_zones WHERE account_id = ?', (account_id,)).fetchone()['n']
    db.close()
    return jsonify({'ok': True, 'saved': True, 'zones': zones})


def _wizard_url(value):
    value = str(value or '').strip().rstrip('/')
    if not re.match(r'^https?://[^\s/]+', value):
        return None
    return value


@app.route('/wizard/unifi', methods=['POST'])
@login_required
def wizard_unifi():
    d = request.get_json(silent=True) or {}
    url = _wizard_url(d.get('url'))
    username = str(d.get('username', '')).strip()
    password = str(d.get('password', ''))
    site = str(d.get('site_name', 'default')).strip() or 'default'
    verify = 1 if d.get('verify_ssl') else 0
    if not url or not username or not password:
        return jsonify({'ok': False, 'error': 'Fill in the address, username and password.'})
    clear_cached_client()
    if not UnifiClient(url, username, password, site=site, verify_ssl=bool(verify)).test_connection():
        return jsonify({'ok': False, 'error': 'Could not sign in to UniFi. Check the address and the local admin account.'})
    if not d.get('save'):
        return jsonify({'ok': True, 'saved': False})
    db = get_db()
    db.execute('UPDATE unifi_settings SET url = ?, username = ?, password = ?, site_name = ?, verify_ssl = ? WHERE id = 1',
               (url, username, password, site, verify))
    db.commit()
    db.close()
    clear_cached_client()
    try:
        wans = _refresh_unifi_wans()
    except Exception:
        wans = 0
    return jsonify({'ok': True, 'saved': True, 'wans': wans})


@app.route('/wizard/npm', methods=['POST'])
@login_required
def wizard_npm():
    d = request.get_json(silent=True) or {}
    url = _wizard_url(d.get('url'))
    email = str(d.get('email', '')).strip()
    password = str(d.get('password', ''))
    if not url or not email or not password:
        return jsonify({'ok': False, 'error': 'Fill in the address, email and password.'})
    if not NpmClient(url, email, password).test_connection():
        return jsonify({'ok': False, 'error': 'Could not sign in to Nginx Proxy Manager. Check the address and login.'})
    if not d.get('save'):
        return jsonify({'ok': True, 'saved': False})
    db = get_db()
    db.execute('UPDATE npm_settings SET url = ?, email = ?, password = ? WHERE id = 1', (url, email, password))
    db.commit()
    db.close()
    return jsonify({'ok': True, 'saved': True})


@app.route('/wizard/finish', methods=['POST'])
@login_required
def wizard_finish():
    set_setting('WIZARD_DONE', '1')
    return jsonify({'ok': True, 'next': url_for('dashboard')})


@app.route('/wizard/skip', methods=['POST'])
@login_required
def wizard_skip():
    set_setting('WIZARD_DONE', '1')
    return redirect(url_for('dashboard'))


# ---------------------------------------------------------------------------
# DNS & WAN wizard (second wizard): DNS records, outgoing routes, incoming port forwards, test and save.
# Every UniFi change shows a plain-language preview first and needs an explicit confirm.
# ---------------------------------------------------------------------------
def _wiz2_client():
    client = get_unifi_client()
    if not client or not client.is_connected():
        return None
    return client


@app.route('/wizard2')
@login_required
def wizard2():
    if _wiz2_client():
        try:
            _refresh_unifi_wans()        # make sure the internet connections exist in the list below
        except Exception:
            logger.warning('DNS & WAN wizard: could not refresh WANs from UniFi')
    db = get_db()
    wans = db.execute('SELECT id, name, nickname, current_ip FROM wan_interfaces ORDER BY name').fetchall()
    recs = db.execute('''
        SELECT r.id, r.name, r.type, r.content, r.auto_update, r.wan_id, z.name AS zone_name
        FROM cf_records r JOIN cf_zones z ON r.zone_id = z.id
        WHERE r.type IN ('A', 'AAAA') ORDER BY z.name, r.name
    ''').fetchall()
    db.close()
    zones = {}
    for r in recs:
        zones.setdefault(r['zone_name'], []).append(dict(r))
    return render_template('wizard2.html', wans=[dict(w) for w in wans], zones=zones,
                           has_unifi=bool(_wiz2_client()))


@app.route('/wizard2/data')
@login_required
def wizard2_data():
    client = _wiz2_client()
    if not client:
        return jsonify({'ok': False, 'error': 'UniFi is not connected. Connect it in the first wizard.'})
    overview, err = unifi_policies.get_overview(client)
    wans = policy_wizard.wan_list(client)
    _apply_nicknames(overview=overview, wans=wans)
    return jsonify({'ok': True, 'wans': wans, 'clients': policy_wizard.list_clients(client),
                    'own': policy_wizard.own_rules(client), 'overview': overview, 'overview_error': err})


@app.route('/wizard2/records', methods=['POST'])
@login_required
def wizard2_records():
    changes = (request.get_json(silent=True) or {}).get('changes', [])
    db = get_db()
    valid_wans = {r['id'] for r in db.execute('SELECT id FROM wan_interfaces').fetchall()}
    n = 0
    for c in changes:
        wan = c.get('wan_id')
        wan = int(wan) if str(wan).isdigit() and int(wan) in valid_wans else None
        db.execute('UPDATE cf_records SET auto_update = ?, wan_id = ? WHERE id = ? AND type IN (\'A\', \'AAAA\')',
                   (1 if c.get('auto_update') else 0, wan, str(c.get('id', ''))))
        n += 1
    db.commit()
    db.close()
    return jsonify({'ok': True, 'saved': n})


@app.route('/wizard2/<kind>/<step>', methods=['POST'])
@login_required
def wizard2_change(kind, step):
    """kind: route | forward;  step: preview | create. Create needs confirm=true."""
    if kind not in ('route', 'forward', 'static') or step not in ('preview', 'create'):
        return jsonify({'ok': False, 'error': 'Unknown request.'}), 404
    client = _wiz2_client()
    if not client:
        return jsonify({'ok': False, 'error': 'UniFi is not connected.'})
    d = request.get_json(silent=True) or {}
    if kind == 'route':
        payload, preview, err = policy_wizard.build_route(client, d.get('name'), d.get('mac'), d.get('wan_id'), d.get('kill_switch'))
    elif kind == 'static':
        payload, preview, err = policy_wizard.build_tailnet_route(client, d.get('ip'))
    else:
        payload, preview, err = policy_wizard.build_forward(client, d.get('name'), d.get('wan_key'), d.get('proto'),
                                                            d.get('ext_port'), d.get('ip'), d.get('int_port'))
    if err:
        return jsonify({'ok': False, 'error': err})
    if step == 'preview':
        return jsonify({'ok': True, 'preview': preview})
    if d.get('confirm') is not True:
        return jsonify({'ok': False, 'error': 'Confirm the change first.'})
    creators = {'route': policy_wizard.create_route, 'forward': policy_wizard.create_forward, 'static': policy_wizard.create_static}
    ok, err = creators[kind](client, payload)
    if ok:
        logger.info('DNS & WAN wizard: created UniFi %s "%s"', kind, payload.get('description') or payload.get('name'))
    return jsonify({'ok': ok, 'error': err})


@app.route('/wizard2/delete', methods=['POST'])
@login_required
def wizard2_delete():
    client = _wiz2_client()
    d = request.get_json(silent=True) or {}
    if not client or d.get('kind') not in ('route', 'forward', 'static') or not d.get('id'):
        return jsonify({'ok': False, 'error': 'UniFi is not connected.'})
    ok, err = policy_wizard.delete_own(client, d['kind'], str(d['id']))
    return jsonify({'ok': ok, 'error': err})


@app.route('/wizard2/test', methods=['POST'])
@login_required
def wizard2_test():
    """Dry run: what would the DNS update do right now? Nothing is written."""
    db = get_db()
    auto_ip = (db.execute('SELECT current_ip FROM settings WHERE id = 1').fetchone() or {'current_ip': ''})['current_ip']
    rows = db.execute('''
        SELECT r.name, r.type, r.content, r.wan_id, COALESCE(NULLIF(w.nickname, ''), w.name) AS wan_name, w.current_ip AS wan_ip
        FROM cf_records r LEFT JOIN wan_interfaces w ON r.wan_id = w.id
        WHERE r.auto_update = 1 AND r.type = 'A' ORDER BY r.name
    ''').fetchall()
    db.close()
    out = []
    for r in rows:
        if r['wan_id']:
            ip, via = r['wan_ip'], r['wan_name']
        else:
            ip, via = auto_ip, 'automatic'
        if not ip:
            status, note = 'wait', 'No address known yet for %s.' % via
        elif ip == r['content']:
            status, note = 'ok', 'Up to date (%s).' % ip
        else:
            status, note = 'change', 'Would change %s to %s.' % (r['content'] or 'empty', ip)
        out.append({'name': r['name'], 'via': via, 'status': status, 'note': note})
    return jsonify({'ok': True, 'unifi': bool(_wiz2_client()), 'records': out})


@app.route('/wizard2/run-update', methods=['POST'])
@login_required
def wizard2_run_update():
    if (request.get_json(silent=True) or {}).get('confirm') is not True:
        return jsonify({'ok': False, 'error': 'Confirm first.'})
    result = check_and_update_ip(force=False)
    return jsonify({'ok': True, 'message': result.get('message', '')})


@app.route('/wizard2/finish', methods=['POST'])
@login_required
def wizard2_finish():
    set_setting('WIZARD2_DONE', '1')
    return jsonify({'ok': True, 'next': url_for('dashboard')})


# ---------------------------------------------------------------------------
# Tailscale (optional, read-only): connect with an access token, list the tailnet's devices
# ---------------------------------------------------------------------------
@app.route('/tailscale/local/status')
@login_required
def tailscale_local_status():
    try:
        st = tailscale_local.status()
    except Exception as e:          # never let a Tailscale problem break the page
        logger.warning('Tailscale status failed: %s', type(e).__name__)
        st = {'installed': False, 'state': '', 'auth_url': '', 'self': {}, 'devices': [], 'installing': {'state': 'idle', 'msg': ''}}
    st['devices'] = len(st['devices'])
    return jsonify(st)


@app.route('/tailscale/local/install', methods=['POST'])
@login_required
def tailscale_local_install():
    if (request.get_json(silent=True) or {}).get('confirm') is not True:
        return jsonify({'ok': False, 'error': 'Confirm first.'})
    return jsonify({'ok': tailscale_local.install()})


@app.route('/tailscale/local/login', methods=['POST'])
@login_required
def tailscale_local_login():
    return jsonify({'ok': tailscale_local.login()})


@app.route('/tailscale/local/diag')
@login_required
def tailscale_local_diag():
    return jsonify({'text': tailscale_local.diagnostics()})


@app.route('/tailscale/local/logout', methods=['POST'])
@login_required
def tailscale_local_logout():
    set_setting('TAILSCALE_ENABLED', '')
    return jsonify({'ok': tailscale_local.logout()})


@app.route('/tailscale/status')
@login_required
def tailscale_status():
    try:
        local = tailscale_local.status()['state'] == 'Running'
    except Exception:
        local = False
    return jsonify({'enabled': get_setting('TAILSCALE_ENABLED', '') == '1',
                    'connected': bool(get_setting('TAILSCALE_API_KEY', '')) or local,
                    'tailnet': get_setting('TAILSCALE_TAILNET', '-') or '-'})


@app.route('/tailscale/test', methods=['POST'])
@login_required
def tailscale_test():
    d = request.get_json(silent=True) or {}
    key = str(d.get('api_key', '')).strip() or get_setting('TAILSCALE_API_KEY', '')
    tailnet = str(d.get('tailnet', '')).strip() or get_setting('TAILSCALE_TAILNET', '-') or '-'
    devices, err = tailscale.list_devices(key, tailnet)
    if err:
        return jsonify({'ok': False, 'error': err})
    return jsonify({'ok': True, 'count': len(devices)})


@app.route('/tailscale/save', methods=['POST'])
@login_required
def tailscale_save():
    d = request.get_json(silent=True) or {}
    key = str(d.get('api_key', '')).strip() or get_setting('TAILSCALE_API_KEY', '')
    tailnet = str(d.get('tailnet', '')).strip() or '-'
    devices, err = tailscale.list_devices(key, tailnet)
    if err:
        return jsonify({'ok': False, 'error': err})
    set_setting('TAILSCALE_API_KEY', key)
    set_setting('TAILSCALE_TAILNET', tailnet)
    set_setting('TAILSCALE_ENABLED', '1' if d.get('enabled', True) else '')
    return jsonify({'ok': True, 'saved': True, 'count': len(devices)})


@app.route('/tailscale/toggle', methods=['POST'])
@login_required
def tailscale_toggle():
    on = bool((request.get_json(silent=True) or {}).get('enabled'))
    if on and not get_setting('TAILSCALE_API_KEY', '') and tailscale_local.status()['state'] != 'Running':
        return jsonify({'ok': False, 'error': 'Connect Tailscale first.'})
    set_setting('TAILSCALE_ENABLED', '1' if on else '')
    return jsonify({'ok': True, 'enabled': on})


@app.route('/tailscale/devices')
@login_required
def tailscale_devices():
    if get_setting('TAILSCALE_ENABLED', '') != '1':
        return jsonify({'ok': True, 'enabled': False, 'devices': []})
    if not get_setting('TAILSCALE_API_KEY', ''):
        st = tailscale_local.status()
        if st['state'] == 'Running':
            return jsonify({'ok': True, 'enabled': True, 'devices': st['devices']})
    devices, err = tailscale.list_devices(get_setting('TAILSCALE_API_KEY', ''), get_setting('TAILSCALE_TAILNET', '-'))
    if err:
        return jsonify({'ok': False, 'enabled': True, 'error': err})
    return jsonify({'ok': True, 'enabled': True, 'devices': devices})


@app.route('/settings/reset', methods=['POST'])
@login_required
def settings_reset():
    """Back to a fresh install: settings, password and licence link are cleared and you are signed out.
    Needs the exact word RESET; nothing outside UpdateIP is touched."""
    if request.form.get('confirm_text', '') != 'RESET':
        flash('Nothing was reset. Type RESET exactly to confirm.', 'warning')
        return redirect(url_for('settings'))
    db = get_db()
    for table in ('cf_records', 'cf_zones', 'cf_accounts', 'ip_log', 'update_log', 'wan_interfaces',
                  'unifi_settings', 'npm_settings', 'settings', 'app_settings', 'users'):
        db.execute('DELETE FROM %s' % table)
    db.commit()
    db.close()
    init_db()                      # puts the default rows back
    ensure_admin()                 # admin / admin again, with the forced password change
    licence.unlink()               # the BluexDEV account must be linked again
    clear_cached_client()
    reschedule_job()
    logger.info('All settings were reset by the user')
    session.clear()
    flash('Everything was reset. Sign in with admin / admin and choose a new password.', 'success')
    return redirect(url_for('login'))


def _ts_dns_plan(d):
    """Validate a 'point a name at a Tailscale device' request. Returns (plan, error)."""
    if get_setting('TAILSCALE_ENABLED', '') != '1':
        return None, 'Turn Tailscale on first.'
    zone_id = str(d.get('zone_id', ''))
    label = str(d.get('name', '')).strip().lower().rstrip('.')
    ip = str(d.get('ip', '')).strip()
    if not re.match(r'^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}$', ip):
        return None, 'Choose a Tailscale device.'
    db = get_db()
    zone = db.execute('SELECT z.id, z.name, z.account_id, a.api_token FROM cf_zones z '
                      'JOIN cf_accounts a ON z.account_id = a.id WHERE z.id = ?', (zone_id,)).fetchone()
    if not zone:
        db.close()
        return None, 'Choose a domain.'
    if not re.match(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$', label):
        db.close()
        return None, 'Enter a name using letters, numbers and hyphens, for example "nas".'
    full = label if label.endswith('.' + zone['name']) or label == zone['name'] else '%s.%s' % (label, zone['name'])
    existing = db.execute("SELECT id, content, auto_update FROM cf_records WHERE zone_id = ? AND name = ? AND type = 'A'",
                          (zone['id'], full)).fetchone()
    db.close()
    if existing and existing['auto_update']:
        return None, '"%s" is kept up to date with your public IP. Turn that off first, or choose another name.' % full
    return {'zone': dict(zone), 'name': full, 'ip': ip, 'existing': dict(existing) if existing else None}, None


@app.route('/tailscale/dns/<step>', methods=['POST'])
@login_required
def tailscale_dns(step):
    """Create or change an A record that points at a Tailscale device. Preview first, then explicit confirm."""
    if step not in ('preview', 'create'):
        return jsonify({'ok': False, 'error': 'Unknown request.'}), 404
    d = request.get_json(silent=True) or {}
    plan, err = _ts_dns_plan(d)
    if err:
        return jsonify({'ok': False, 'error': err})
    if plan['existing']:
        text = '%s will change from %s to %s (a Tailscale address). It is not proxied by Cloudflare.' % (
            plan['name'], plan['existing']['content'] or 'empty', plan['ip'])
    else:
        text = '%s will be created and point to %s (a Tailscale address). It is not proxied by Cloudflare. ' \
               'Only devices on your tailnet can reach that address.' % (plan['name'], plan['ip'])
    if step == 'preview':
        return jsonify({'ok': True, 'preview': text})
    if d.get('confirm') is not True:
        return jsonify({'ok': False, 'error': 'Confirm the change first.'})
    token = plan['zone']['api_token']
    if plan['existing']:
        ok, res = cf_update_record(token, plan['zone']['id'], plan['existing']['id'], plan['name'], plan['ip'],
                                   proxied=False, record_type='A')
    else:
        ok, res = create_dns_record(token, plan['zone']['id'], 'A', plan['name'], plan['ip'], proxied=False)
    if not ok:
        return jsonify({'ok': False, 'error': 'Cloudflare did not accept the change: %s' % res})
    _sync_account(plan['zone']['account_id'])
    logger.info('Tailscale DNS: %s -> %s', plan['name'], plan['ip'])
    return jsonify({'ok': True})


@app.route('/tailscale/dns/zones')
@login_required
def tailscale_dns_zones():
    db = get_db()
    rows = db.execute('SELECT id, name FROM cf_zones ORDER BY name').fetchall()
    db.close()
    return jsonify({'zones': [dict(r) for r in rows]})


@app.template_filter('wan_label')
def wan_label(w):
    """The nickname of a WAN if it has one, otherwise its name."""
    try:
        return (w['nickname'] or '').strip() or w['name']
    except (KeyError, IndexError, TypeError):
        return w['name']


def _apply_nicknames(overview=None, wans=None):
    """Show the user's nicknames for UniFi's internet connections (matched by the WAN key: wan, wan2, ...)."""
    db = get_db()
    rows = db.execute('SELECT unifi_wan_name, nickname FROM wan_interfaces').fetchall()
    db.close()
    nick = {(r['unifi_wan_name'] or '').lower(): (r['nickname'] or '').strip() for r in rows if (r['nickname'] or '').strip()}
    for w in list((overview or {}).get('wans', [])) + list(wans or []):
        n = nick.get((w.get('key') or '').lower())
        if n:
            w['original'] = w.get('name')
            w['name'] = n


@app.route('/wizard2/nicknames', methods=['POST'])
@login_required
def wizard2_nicknames():
    items = (request.get_json(silent=True) or {}).get('items', [])
    db = get_db()
    for it in items:
        if str(it.get('id', '')).isdigit():
            db.execute('UPDATE wan_interfaces SET nickname = ? WHERE id = ?',
                       (str(it.get('nickname', '')).strip()[:40], int(it['id'])))
    db.commit()
    db.close()
    return jsonify({'ok': True})


def _review_inputs():
    """Gather what Cloudflare (local copy), UpdateIP, Nginx Proxy Manager and UniFi say. Read only."""
    db = get_db()
    records = [dict(r) for r in db.execute(
        "SELECT r.id, r.zone_id, r.account_id, r.name, r.content, r.proxied, r.auto_update, r.wan_id, a.api_token "
        "FROM cf_records r JOIN cf_accounts a ON r.account_id = a.id WHERE r.type = 'A' ORDER BY r.name").fetchall()]
    wans = [{'id': w['id'], 'label': (w['nickname'] or '').strip() or w['name'], 'key': (w['unifi_wan_name'] or '').lower(),
             'ip': w['current_ip'] or ''} for w in db.execute('SELECT * FROM wan_interfaces ORDER BY name').fetchall()]
    npm_row = db.execute('SELECT url FROM npm_settings WHERE id = 1').fetchone()
    db.close()
    npm_hosts = []
    try:
        npm = get_npm_client()
        if npm:
            npm_hosts = npm.list_proxy_hosts() or []
    except Exception:
        logger.warning('Review: could not read Nginx Proxy Manager')
    forwards, client = [], _wiz2_client()
    if client:
        forwards = policy_wizard._get(client, policy_wizard._FORWARDS)
    return records, wans, npm_hosts, review.private_host(npm_row['url'] if npm_row else ''), forwards, client


@app.route('/wizard2/review', methods=['POST'])
@login_required
def wizard2_review():
    d = request.get_json(silent=True) or {}
    choices = d.get('choices', {})
    records, wans, npm_hosts, npm_ip, forwards, client = _review_inputs()
    plan = review.build_plan(records, wans, npm_hosts, npm_ip, forwards, {str(k): v for k, v in choices.items()},
                             {str(k): v for k, v in (d.get('npm_targets') or {}).items()})
    return jsonify({'ok': True, 'wans': wans, 'unifi': bool(client), 'npm': bool(npm_hosts) or bool(npm_ip), **plan})


@app.route('/wizard2/review/apply', methods=['POST'])
@login_required
def wizard2_review_apply():
    d = request.get_json(silent=True) or {}
    if d.get('confirm') is not True:
        return jsonify({'ok': False, 'error': 'Confirm the changes first.'})
    records, wans, npm_hosts, npm_ip, forwards, client = _review_inputs()
    plan = review.build_plan(records, wans, npm_hosts, npm_ip, forwards, {str(k): v for k, v in (d.get('choices') or {}).items()},
                             {str(k): v for k, v in (d.get('npm_targets') or {}).items()})
    wanted = set(d.get('actions') or [])
    by_rec = {str(r['id']): r for r in records}
    results, touched_accounts = [], set()
    order = {'npm': 0, 'unifi': 1, 'cloudflare': 2, 'local': 3}
    for a in sorted([a for a in plan['actions'] if a['id'] in wanted], key=lambda a: order[a['kind']]):
        ok, msg = False, ''
        try:
            if a['kind'] == 'unifi':
                if not client:
                    msg = 'UniFi is not connected.'
                else:
                    payload, _, err = policy_wizard.build_forward(client, 'Nginx Proxy Manager port %d' % a['port'], a['wan_key'],
                                                                  'tcp', a['port'], a['ip'], a['port'])
                    ok, msg = (False, err) if err else policy_wizard.create_forward(client, payload)
            elif a['kind'] == 'npm':
                npm = get_npm_client()
                if not npm:
                    msg = 'Nginx Proxy Manager is not connected.'
                else:
                    t = a['target']
                    data = {'domain_names': [by_rec[a['record']]['name']], 'forward_scheme': t['scheme'], 'forward_host': t['host'],
                            'forward_port': t['port'], 'block_exploits': True, 'caching_enabled': False,
                            'allow_websocket_upgrade': True, 'http2_support': False, 'hsts_enabled': False,
                            'hsts_subdomains': False, 'ssl_forced': False, 'access_list_id': 0, 'certificate_id': 0,
                            'meta': {'letsencrypt_agree': False, 'dns_challenge': False}, 'advanced_config': '', 'locations': []}
                    ok, res = npm.create_proxy_host(data)
                    msg = '' if ok else str(res)
            elif a['kind'] == 'cloudflare':
                r = by_rec[a['record']]
                ok, res = cf_update_record(r['api_token'], r['zone_id'], r['id'], r['name'], a['ip'],
                                           proxied=bool(r['proxied']), record_type='A')
                msg = '' if ok else str(res)
                touched_accounts.add(r['account_id'])
            else:
                db = get_db()
                db.execute('UPDATE cf_records SET auto_update = 1, wan_id = ? WHERE id = ?', (a['wan_id'], a['record']))
                db.commit()
                db.close()
                ok = True
        except Exception as e:
            msg = 'Something went wrong (%s).' % type(e).__name__
        results.append({'id': a['id'], 'title': a['title'], 'ok': bool(ok), 'error': msg or None})
        logger.info('Review: %s -> %s', a['id'], 'ok' if ok else 'failed')
    for acc in touched_accounts:
        _sync_account(acc)
    return jsonify({'ok': True, 'results': results})


@app.route('/policies')
@login_required
def policies():
    """Read-only overview of UniFi routing policies per WAN (nothing is changed)."""
    overview, error = None, None
    client = get_unifi_client()
    if not client or not client.is_connected():
        error = 'UniFi is not connected.'
    else:
        overview, error = unifi_policies.get_overview(client)
        _apply_nicknames(overview=overview)
    return render_template('policies.html', overview=overview, error=error)


@app.route('/wan')
@login_required
def wan_list():
    db = get_db()
    unifi = db.execute('SELECT * FROM unifi_settings WHERE id = 1').fetchone()
    # Check UniFi connection & get live WAN details (reuses cached session)
    unifi_connected = False
    unifi_wans = {}  # {name: {ip, isp_name, isp_org, status, ...}}
    client = get_unifi_client()
    if client:
        unifi_connected = client.is_connected()
        if unifi_connected:
            unifi_wans = client.get_wan_details()
            # Auto-sync: create/update WAN interfaces from UniFi
            for unifi_name, info in unifi_wans.items():
                ip = info.get('ip', '')
                isp = info.get('isp_name', '') or info.get('isp_org', '')
                display_name = f"{unifi_name} ({isp})" if isp else unifi_name
                existing = db.execute(
                    'SELECT id, name FROM wan_interfaces WHERE unifi_wan_name = ?', (unifi_name,)
                ).fetchone()
                if not existing:
                    db.execute(
                        'INSERT INTO wan_interfaces (name, detect_method, unifi_wan_name, current_ip, isp_name) '
                        'VALUES (?, ?, ?, ?, ?)',
                        (display_name, 'unifi', unifi_name, ip, isp))
                else:
                    db.execute(
                        'UPDATE wan_interfaces SET current_ip = ?, isp_name = ?, last_checked = CURRENT_TIMESTAMP WHERE id = ?',
                        (ip, isp, existing['id']))
            db.commit()
    wans = db.execute('SELECT * FROM wan_interfaces ORDER BY name').fetchall()
    db.close()
    return render_template('wan.html', wans=wans, unifi=unifi,
                           unifi_connected=unifi_connected,
                           unifi_wans=unifi_wans)


@app.route('/wan/add', methods=['POST'])
@login_required
def wan_add():
    name = request.form.get('name', '').strip()
    detect_method = request.form.get('detect_method', 'auto')
    static_ip = request.form.get('static_ip', '').strip()
    unifi_wan_name = request.form.get('unifi_wan_name', '').strip()
    if not name:
        flash('WAN name is required', 'danger')
        return redirect(url_for('wan_list'))
    if detect_method not in ('auto', 'static', 'unifi'):
        detect_method = 'auto'
    db = get_db()
    db.execute(
        'INSERT INTO wan_interfaces (name, detect_method, static_ip, unifi_wan_name) VALUES (?, ?, ?, ?)',
        (name, detect_method, static_ip, unifi_wan_name))
    db.commit()
    db.close()
    flash(f'WAN "{name}" added', 'success')
    return redirect(url_for('wan_list'))


@app.route('/wan/<int:wan_id>/edit', methods=['POST'])
@login_required
def wan_edit(wan_id):
    nickname = request.form.get('nickname', '').strip()[:40]
    name = request.form.get('name', '').strip()
    detect_method = request.form.get('detect_method', 'auto')
    static_ip = request.form.get('static_ip', '').strip()
    unifi_wan_name = request.form.get('unifi_wan_name', '').strip()
    if not name:
        flash('WAN name is required', 'danger')
        return redirect(url_for('wan_list'))
    if detect_method not in ('auto', 'static', 'unifi'):
        detect_method = 'auto'
    db = get_db()
    db.execute(
        'UPDATE wan_interfaces SET name = ?, detect_method = ?, static_ip = ?, unifi_wan_name = ?, nickname = ? WHERE id = ?',
        (name, detect_method, static_ip, unifi_wan_name, nickname, wan_id))
    db.commit()
    db.close()
    flash(f'WAN "{name}" updated', 'success')
    return redirect(url_for('wan_list'))


@app.route('/wan/<int:wan_id>/delete', methods=['POST'])
@login_required
def wan_delete(wan_id):
    db = get_db()
    db.execute('UPDATE cf_records SET wan_id = NULL WHERE wan_id = ?', (wan_id,))
    db.execute('DELETE FROM wan_interfaces WHERE id = ?', (wan_id,))
    db.commit()
    db.close()
    flash('WAN interface deleted', 'success')
    return redirect(url_for('wan_list'))


@app.route('/wan/unifi-settings', methods=['POST'])
@login_required
def wan_unifi_settings():
    url = request.form.get('url', '').strip().rstrip('/')
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    site_name = request.form.get('site_name', 'default').strip() or 'default'
    verify_ssl = 1 if request.form.get('verify_ssl') == 'on' else 0
    if not url or not username or not password:
        flash('All UniFi connection fields are required', 'danger')
        return redirect(url_for('accounts'))
    # Clear cached client since credentials are changing
    clear_cached_client()
    client = UnifiClient(url, username, password, site=site_name, verify_ssl=bool(verify_ssl))
    if not client.test_connection():
        flash('Could not connect to UniFi controller. Check URL and credentials.', 'danger')
        return redirect(url_for('accounts'))
    db = get_db()
    db.execute(
        'UPDATE unifi_settings SET url = ?, username = ?, password = ?, site_name = ?, verify_ssl = ? WHERE id = 1',
        (url, username, password, site_name, verify_ssl))
    db.commit()
    db.close()
    # Force new cached client with the saved credentials
    clear_cached_client()
    flash('UniFi connection saved and verified', 'success')
    return redirect(url_for('accounts'))


@app.route('/wan/unifi-sync', methods=['POST'])
@login_required
def wan_unifi_sync():
    """Force re-sync WAN interfaces from UniFi controller."""
    client = get_unifi_client()
    if not client:
        flash('Configure UniFi connection first', 'danger')
        return redirect(url_for('wan_list'))
    if not client.is_connected():
        flash('Could not connect to UniFi controller', 'danger')
        return redirect(url_for('wan_list'))
    wan_details = client.get_wan_details()
    if not wan_details:
        flash('No WAN interfaces found on UniFi controller', 'warning')
        return redirect(url_for('wan_list'))
    db = get_db()
    created = 0
    for unifi_name, info in wan_details.items():
        ip = info.get('ip', '')
        isp = info.get('isp_name', '') or info.get('isp_org', '')
        display_name = f"{unifi_name} ({isp})" if isp else unifi_name
        existing = db.execute(
            'SELECT id FROM wan_interfaces WHERE unifi_wan_name = ?', (unifi_name,)
        ).fetchone()
        if not existing:
            db.execute(
                'INSERT INTO wan_interfaces (name, detect_method, unifi_wan_name, current_ip, isp_name) '
                'VALUES (?, ?, ?, ?, ?)',
                (display_name, 'unifi', unifi_name, ip, isp))
            created += 1
        else:
            db.execute(
                'UPDATE wan_interfaces SET current_ip = ?, isp_name = ?, last_checked = CURRENT_TIMESTAMP WHERE id = ?',
                (ip, isp, existing['id']))
    db.commit()
    db.close()
    flash(f'Synced {len(wan_details)} WAN(s) from UniFi. {created} new interface(s) created.', 'success')
    return redirect(url_for('wan_list'))


# ---------------------------------------------------------------------------
# Jinja filters
# ---------------------------------------------------------------------------

@app.template_filter('timeago')
def timeago_filter(value):
    """Convert a UTC timestamp to a relative 'x minutes ago' string."""
    if not value:
        return '—'
    try:
        if isinstance(value, str):
            dt = datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
        else:
            dt = value.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        diff = now - dt
        seconds = int(diff.total_seconds())
        if seconds < 60:
            return 'just now'
        minutes = seconds // 60
        if minutes < 60:
            return f'{minutes}m ago'
        hours = minutes // 60
        if hours < 24:
            return f'{hours}h ago'
        days = hours // 24
        return f'{days}d ago'
    except Exception:
        return str(value)


@app.template_filter('localtime')
def localtime_filter(value):
    """Convert a UTC timestamp string to the configured timezone."""
    if not value:
        return ''
    try:
        db = get_db()
        tz_name = db.execute('SELECT timezone FROM settings WHERE id = 1').fetchone()['timezone']
        db.close()
        tz = ZoneInfo(tz_name)
    except Exception:
        tz = ZoneInfo('UTC')
    try:
        if isinstance(value, str):
            dt = datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
        else:
            dt = value.replace(tzinfo=timezone.utc)
        return dt.astimezone(tz).strftime('%Y-%m-%d %H:%M:%S')
    except Exception:
        return str(value)


# ---------------------------------------------------------------------------
# Init & run
# ---------------------------------------------------------------------------

def create_app():
    init_db()
    ensure_admin()
    # Apply mDNS hostname from settings
    try:
        db = get_db()
        s = db.execute('SELECT mdns_hostname FROM settings WHERE id = 1').fetchone()
        db.close()
        if s and s['mdns_hostname']:
            apply_mdns_hostname(s['mdns_hostname'])
    except Exception:
        pass
    from console_setup import ensure_console_defaults
    ensure_console_defaults()
    scheduler.init_app(app)
    scheduler.start()
    reschedule_job()
    register_auth_selaa_jobs()
    return app


if __name__ == '__main__':
    create_app()
    app.run(host='0.0.0.0', port=5000, debug=False)
