"""
Host Manager Bot v4 — Clean Edition (No Ads)
Buttons-Only Navigation | Decluttered Main Menu & Settings Submenus
Direct Button Support | Upload Skip Flow | Hardened ZIP Security

Config:
  Set env var HOST_BOT_TOKEN (and optionally HOST_BOT_OWNER_ID, HOST_BOT_ADMINS),
  OR create token.txt next to this file containing your Telegram bot token.

Run:
  pip install python-telegram-bot>=21.0
  python Hostv4_Clean.py
"""
import asyncio
import functools
import hashlib
import html
import io
import json
import logging
import os
import re
import secrets
import shlex
import shutil
import signal
import string
import sys
import tarfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from telegram import (
    BotCommand,
    BotCommandScopeChat,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    LinkPreviewOptions,
    ReplyKeyboardRemove,
    Update,
)
from telegram.constants import ParseMode
from telegram.error import BadRequest, Forbidden, TelegramError
from telegram.ext import (
    ApplicationBuilder,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    Defaults,
    MessageHandler,
    filters,
)

# =========================================================
# PATHS / CONSTANTS / STYLING
# =========================================================
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
LOGS_DIR = BASE_DIR / "host_logs"
TMP_DIR = BASE_DIR / "host_tmp"
HOSTED_DIR = BASE_DIR / "hosted_bots"
BACKUP_DIR = BASE_DIR / "host_backups"
PER_BOT_BACKUP_DIR = BACKUP_DIR / "per_bot"

for _d in (DATA_DIR, LOGS_DIR, TMP_DIR, HOSTED_DIR, BACKUP_DIR, PER_BOT_BACKUP_DIR):
    _d.mkdir(parents=True, exist_ok=True)

CONFIG_PATH = DATA_DIR / "host_config.json"
STATE_PATH = DATA_DIR / "host_state.json"

NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,20}$")
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

LINE = "━━━━━━━━━━━━━━━━━━"
THIN = "┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈"
NOPREVIEW = LinkPreviewOptions(is_disabled=True)
REMOVE_KB = ReplyKeyboardRemove()

COLOR_FALLBACK = {"primary": "🔹 ", "success": "🟢 ", "danger": "🔴 "}
_STYLE_OK: Optional[bool] = None

# Optional: paste your Telegram Premium Custom Animated Emoji IDs below.
# Leave "" to use crisp universal emojis automatically (safe for all users & bots).
CUSTOM_EMOJIS: Dict[str, str] = {
    "sparkle": "",
    "server": "",
    "bot": "",
    "ram": "",
    "key": "",
    "users": "",
    "admin": "",
    "bolt": "",
    "fire": "",
    "lock": "",
    "check": "",
    "cross": "",
    "folder": "",
    "upload": "",
    "backup": "",
    "chart": "",
    "bell": "",
    "settings": "",
    "terminal": "",
    "crown": "",
}


def E(name: str, fallback: str) -> str:
    """Return animated Telegram custom emoji HTML if configured, else fallback emoji."""
    eid = CUSTOM_EMOJIS.get(name, "").strip()
    if eid:
        return f'<tg-emoji emoji-id="{html.escape(eid)}">{fallback}</tg-emoji>'
    return fallback


FORBIDDEN_CHILD_ENV_KEYS = {
    "HOST_BOT_TOKEN", "HOST_BOT_ADMINS", "HOST_BOT_OWNER_ID", "HOST_BOT_FORCE_CHANNELS",
    "PY_FILE", "REQUIREMENTS_FILE", "AUTO_UPDATE", "PY_PACKAGES",
}
FORBIDDEN_FILE_REFS = ("host_config.json", "host_state.json", "hostbot")

# ---- RAM / CPU quota rules (Pterodactyl-compatible /proc + SIGSTOP/SIGCONT) ----
MIN_BOT_RAM_MB = 64
MAX_BOT_RAM_MB = 4096
DEFAULT_BOT_RAM_MB = 512  # Used for unlimited admins; regular users always get exact remaining key RAM
MIN_PLAN_RAM_MB = 64

MIN_BOT_CPU = 10
MAX_BOT_CPU = 400
DEFAULT_BOT_CPU = 50      # Used for unlimited admins / legacy entries; regular users get exact remaining key CPU
MIN_PLAN_CPU = 25
CPU_WATCHDOG_INTERVAL = 1.5  # Watchdog poll interval (seconds) for live CPU tracking & duty-cycle throttling
CPU_MIN_THROTTLE_S = 0.05    # 50 ms minimum SIGSTOP pause
CPU_MAX_THROTTLE_S = 0.25    # 250 ms maximum SIGSTOP pause

try:
    _CLK_TCK = float(os.sysconf("SC_CLK_TCK"))
except (AttributeError, ValueError, OSError):
    _CLK_TCK = 100.0

RESTART_WINDOW = 600
RESTART_MAX = 5
LOG_ROTATE_BYTES = 2_000_000

# ---- File hosting & hardened ZIP security limits ----
TG_DOWNLOAD_LIMIT = 20 * 1024 * 1024
TG_UPLOAD_LIMIT = 49 * 1024 * 1024
MAX_BOT_DIR_BYTES = 200 * 1024 * 1024
MAX_ZIP_FILES = 1000
MAX_ZIP_SINGLE_FILE_BYTES = 25 * 1024 * 1024
MAX_ZIP_RATIO = 50  # Blocks zip bombs (e.g. 500 MB expanding from 2 MB)
MAX_LIST_FILES = 2000
UPLOAD_IDLE_SECONDS = 600
FILES_PER_PAGE = 8
SKIP_DIRS = {"__pycache__", ".git", "__MACOSX"}

TEXT_EXTS = {
    ".py", ".sh", ".txt", ".json", ".md", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf",
    ".env", ".csv", ".tsv", ".html", ".htm", ".css", ".js", ".mjs", ".ts", ".sql", ".xml", ".log",
}
BINARY_EXTS = {
    ".session", ".db", ".sqlite", ".sqlite3", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
    ".mp3", ".ogg", ".wav", ".pdf",
}
NESTED_ARCHIVE_EXTS = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar"}
BLOCKED_EXEC_EXTS = {".so", ".elf", ".exe", ".dll", ".bin", ".dylib", ".pyd", ".pyc", ".bat", ".cmd", ".ps1", ".vbs"}
ALLOWED_NAMES = {".env", "procfile", "dockerfile", "license", "makefile"}
ALLOWED_EXTS = TEXT_EXTS | BINARY_EXTS
ENTRY_CANDIDATES = ("main.py", "bot.py", "app.py", "run.py", "start.py", "index.py", "__main__.py")

# High-risk static signatures blocked during upload/ZIP scanning
DANGEROUS_CODE_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"/proc/self/environ", re.I), "attempts to read host environment secrets"),
    (re.compile(r"(?:^|[^A-Za-z0-9_])(?:hosted_bots|host_backups|host_logs|host_tmp)(?:/|\\|\"|')", re.I), "targets protected host directory"),
    (re.compile(r"/dev/tcp/\d+\.\d+\.\d+\.\d+", re.I), "contains reverse-shell pattern"),
    (re.compile(r"\b(?:nc|ncat|netcat)\s+(?:-\S+\s+)*-e\s+", re.I), "contains reverse-shell netcat exec"),
    (re.compile(r"\bpty\.spawn\s*\(", re.I), "contains interactive shell spawn"),
    (re.compile(r"bash\s+-i\s+>&", re.I), "contains bash reverse shell"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", re.I), "contains fork bomb"),
    (re.compile(r"\bos\.(?:setuid|setgid|seteuid|setegid)\s*\(", re.I), "attempts privilege escalation"),
    (re.compile(r"\bctypes\.(?:CDLL|WinDLL|OleDLL)\s*\(", re.I), "attempts native library escape"),
    (re.compile(r"\b(?:exec|eval)\s*\(\s*(?:__import__\s*\(\s*['\"]base64['\"]|base64\.b64decode|zlib\.decompress|codecs\.decode)", re.I), "contains obfuscated exec/eval payload"),
    (re.compile(r"\bshutil\.rmtree\s*\(\s*['\"]/(?:$|['\"]|home|root|etc|var|usr)", re.I), "contains destructive root deletion"),
    (re.compile(r"\brm\s+-[rRfF]{2,}\s+/(?:\s|$|\*)", re.I), "contains destructive rm -rf / command"),
]

JOIN_CACHE_TTL = 600


def _load_token() -> str:
    t = os.getenv("HOST_BOT_TOKEN", "").strip()
    if t:
        return t
    tf = BASE_DIR / "token.txt"
    if tf.exists():
        try:
            first_line = tf.read_text(encoding="utf-8").splitlines()[0].strip()
            if first_line:
                return first_line
        except Exception:
            pass
    return ""


TOKEN = _load_token()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("telegram").setLevel(logging.WARNING)
log = logging.getLogger("hostbot")


# =========================================================
# UTILS
# =========================================================
def esc(s: Any) -> str:
    return html.escape(str(s), quote=False)


def esc_pre(text: str, limit: int = 3000) -> str:
    e = esc(text or "")
    if len(e) <= limit:
        return e
    tail = e[-limit:]
    semi = tail.find(";")
    if 0 <= semi <= 10:
        tail = tail[semi + 1:]
    return "…" + tail


def progress_bar(used: float, total: float, width: int = 10) -> str:
    if total <= 0:
        return "▱" * width + " 0%"
    ratio = max(0.0, min(1.0, float(used) / float(total)))
    filled = int(round(ratio * width))
    return "▰" * filled + "▱" * (width - filled) + f" {int(round(ratio * 100))}%"


def fmt_duration(seconds: float) -> str:
    sec = int(max(0, float(seconds or 0)))
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    parts = []
    if d:
        parts.append(f"{d}d")
    if h:
        parts.append(f"{h}h")
    if m:
        parts.append(f"{m}m")
    if not parts:
        parts.append(f"{s}s")
    return " ".join(parts[:2])


def fmt_ts(ts: Optional[float]) -> str:
    if not ts:
        return "—"
    try:
        return time.strftime("%d %b %Y, %H:%M", time.localtime(float(ts)))
    except Exception:
        return "—"


def fmt_remaining(ts: Optional[float]) -> str:
    if not ts:
        return ""
    left = float(ts) - time.time()
    return f"in {fmt_duration(left)}" if left > 0 else "expired"


def fmt_bytes(n: float) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def atomic_write_json(path: Path, data: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def safe_read_json(path: Path, default: Any = None) -> Any:
    path = Path(path)
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def pid_alive(pid: Any) -> bool:
    try:
        pid = int(pid)
    except Exception:
        return False
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    try:
        stat = Path(f"/proc/{pid}/stat").read_bytes()
        rp = stat.rfind(b")")
        if rp != -1 and stat[rp + 2:rp + 3] == b"Z":
            return False
        return True
    except FileNotFoundError:
        return False
    except Exception:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except Exception:
            return False


def read_cmdline(pid: int) -> List[str]:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        return [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
    except Exception:
        return []


def process_matches(pid: int, cmd_list: List[str]) -> bool:
    if not cmd_list:
        return False
    proc = read_cmdline(pid)
    if not proc:
        return False
    if proc == cmd_list:
        return True
    overlap = sum(1 for t in cmd_list if t in proc)
    if overlap >= max(1, (len(cmd_list) + 1) // 2):
        return True
    bases = {os.path.basename(t) for t in cmd_list if t}
    proc_bases = {os.path.basename(x) for x in proc if x}
    return bool(bases & proc_bases and any(b.endswith(".py") for b in bases))


def read_mem_kb(pid: int) -> Optional[int]:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except Exception:
        return None


def read_meminfo() -> Dict[str, int]:
    data: Dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                data[k] = int(v.strip().split()[0])
    except Exception:
        pass
    return data


def signal_pid_or_group(pid: int, sig: int, pgid: Optional[int] = None) -> None:
    own = os.getpgrp()
    target = None
    try:
        actual = os.getpgid(pid)
        if actual and actual != own:
            target = actual
    except Exception:
        if pgid and pgid > 0 and pgid != own:
            target = pgid
    try:
        if target:
            os.killpg(target, sig)
        else:
            os.kill(pid, sig)
    except ProcessLookupError:
        pass
    except Exception:
        try:
            os.kill(pid, sig)
        except Exception:
            pass


def sanitize_bot_name(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "", (raw or "").strip())
    return cleaned[:20]


def sanitize_filename(raw: str) -> str:
    name = os.path.basename((raw or "").replace("\\", "/")).strip()
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
    if not name or name in (".", ".."):
        name = "file.txt"
    return name[:80]


def normalize_command(raw: str) -> Optional[List[str]]:
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        tokens = shlex.split(raw)
    except ValueError:
        return None
    if not tokens:
        return None
    first = tokens[0]
    base = os.path.basename(first)
    if first.endswith(".py") and not base.startswith("python"):
        tokens = [sys.executable, "-u"] + tokens
    elif base in ("python", "python3") or base.startswith("python3."):
        tokens[0] = sys.executable
    return tokens


def parse_env_text(raw: str) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    raw = (raw or "").strip()
    if raw in ("", "-"):
        return {}, None
    env: Dict[str, str] = {}
    for idx, line in enumerate(raw.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            return None, f"Line {idx}: KEY=VALUE format required."
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if not ENV_KEY_RE.match(k):
            return None, f"Line {idx}: Invalid key '{k}'."
        env[k] = v
    return env, None


def gen_key_code() -> str:
    alphabet = string.ascii_uppercase + string.digits
    parts = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)]
    return "HVN-" + "-".join(parts)


_MEM_CACHE: Dict[str, Any] = {"ts": 0.0, "data": {}}
_CPU_CACHE: Dict[str, Any] = {"ts": 0.0, "data": {}}


def host_cpu_count() -> int:
    try:
        return max(1, int(os.cpu_count() or 1))
    except Exception:
        return 1


def read_proc_stat_cpu(pid: int) -> Optional[Tuple[int, int]]:
    """Return (pgrp, utime + stime ticks) from /proc/[pid]/stat without external deps."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_bytes()
        rp = raw.rfind(b")")
        if rp == -1:
            return None
        fields = raw[rp + 2:].split()
        if len(fields) < 13:
            return None
        return int(fields[2]), int(fields[11]) + int(fields[12])
    except Exception:
        return None


def cpu_ticks_by_pgrp(max_age: float = 0.5) -> Dict[int, int]:
    now = time.monotonic()
    if max_age > 0 and now - float(_CPU_CACHE["ts"]) < max_age:
        return _CPU_CACHE["data"]
    data: Dict[int, int] = {}
    try:
        with os.scandir("/proc") as it:
            for ent in it:
                if not ent.name.isdigit():
                    continue
                parsed = read_proc_stat_cpu(int(ent.name))
                if parsed is not None:
                    pgrp, ticks = parsed
                    data[pgrp] = data.get(pgrp, 0) + ticks
    except Exception:
        pass
    _CPU_CACHE["ts"] = now
    _CPU_CACHE["data"] = data
    return data


def bot_cpu_ticks(pid: int, pgid: Optional[int], tick_map: Optional[Dict[int, int]] = None) -> Optional[int]:
    src = tick_map if tick_map is not None else cpu_ticks_by_pgrp()
    v = src.get(int(pgid or pid))
    if v is not None:
        return v
    parsed = read_proc_stat_cpu(pid)
    return parsed[1] if parsed is not None else None


def mem_by_pgrp(max_age: float = 2.0) -> Dict[int, int]:
    now = time.time()
    if now - float(_MEM_CACHE["ts"]) < max_age:
        return _MEM_CACHE["data"]
    data: Dict[int, int] = {}
    try:
        with os.scandir("/proc") as it:
            for ent in it:
                if not ent.name.isdigit():
                    continue
                try:
                    raw = Path(f"/proc/{ent.name}/stat").read_bytes()
                    rp = raw.rfind(b")")
                    fields = raw[rp + 2:].split()
                    pgrp = int(fields[2])
                    kb = read_mem_kb(int(ent.name))
                    if kb:
                        data[pgrp] = data.get(pgrp, 0) + kb
                except Exception:
                    continue
    except Exception:
        pass
    _MEM_CACHE["ts"] = now
    _MEM_CACHE["data"] = data
    return data


def bot_mem_kb(pid: int, pgid: Optional[int]) -> Optional[int]:
    v = mem_by_pgrp().get(int(pgid or pid))
    return v if v else read_mem_kb(pid)


def parse_chat_ref(raw: str) -> Optional[Any]:
    raw = (raw or "").strip()
    if re.fullmatch(r"-?\d{5,}", raw):
        return int(raw)
    m = re.fullmatch(r"(?:https?://t\.me/|@)?([A-Za-z][A-Za-z0-9_]{3,31})", raw)
    if m:
        return "@" + m.group(1)
    return None


# =========================================================
# MODELS
# =========================================================
@dataclass(frozen=True)
class Quota:
    max_bots: int
    max_ram_mb: int
    max_cpu: int = 0
    unlimited: bool = False


@dataclass
class User:
    user_id: int
    username: str = ""
    is_admin: bool = False
    is_banned: bool = False
    max_bots: int = 0
    max_ram_mb: int = 0
    max_cpu: int = 0
    expires_at: Optional[float] = None
    plan_name: str = "none"
    created_at: float = field(default_factory=time.time)

    def is_expired(self) -> bool:
        return bool(self.expires_at and time.time() > float(self.expires_at))

    def has_access(self) -> bool:
        if self.is_banned:
            return False
        if self.is_admin:
            return True
        if not self.expires_at or self.is_expired():
            return False
        return True

    def quota(self) -> Quota:
        if self.is_admin:
            return Quota(0, 0, 0, True)
        if self.has_access():
            return Quota(int(self.max_bots), int(self.max_ram_mb), int(self.max_cpu))
        return Quota(0, 0, 0)

    def to_dict(self) -> dict:
        return self.__dict__.copy()

    @classmethod
    def from_dict(cls, uid: int, d: dict) -> "User":
        d = d if isinstance(d, dict) else {}
        max_bots = int(d.get("max_bots", 0) or 0)
        if "max_cpu" in d and d.get("max_cpu") is not None:
            max_cpu = int(d.get("max_cpu") or 0)
        elif max_bots > 0:
            # Backward-compatible default for legacy host_config.json entries
            max_cpu = max(MIN_PLAN_CPU, max_bots * DEFAULT_BOT_CPU)
        else:
            max_cpu = 0
        return cls(
            user_id=int(uid),
            username=str(d.get("username") or ""),
            is_admin=bool(d.get("is_admin", False)),
            is_banned=bool(d.get("is_banned", False)),
            max_bots=max_bots,
            max_ram_mb=int(d.get("max_ram_mb", 0) or 0),
            max_cpu=max_cpu,
            expires_at=float(d["expires_at"]) if d.get("expires_at") else None,
            plan_name=str(d.get("plan_name") or "none"),
            created_at=float(d.get("created_at") or time.time()),
        )


@dataclass
class BotEntry:
    name: str
    owner_id: int
    command: List[str]
    workdir: str
    auto_restart: bool = True
    max_ram_mb: int = DEFAULT_BOT_RAM_MB
    max_cpu: int = DEFAULT_BOT_CPU
    env: Dict[str, str] = field(default_factory=dict)
    source_file: str = ""
    added_at: float = field(default_factory=time.time)
    approval_status: str = "approved"  # approved | pending | rejected

    def to_dict(self) -> dict:
        return self.__dict__.copy()

    @classmethod
    def from_dict(cls, name: str, d: dict) -> "BotEntry":
        d = d if isinstance(d, dict) else {}
        cmd = d.get("command") or []
        if isinstance(cmd, str):
            cmd = shlex.split(cmd)
        if not isinstance(cmd, list) or not cmd:
            raise ValueError("Invalid command")
        wd = str(d.get("workdir") or "")
        if not wd:
            raise ValueError("Workdir missing")
        env_raw = d.get("env") if isinstance(d.get("env"), dict) else {}
        status = str(d.get("approval_status") or "approved").lower()
        if status not in ("approved", "pending", "rejected"):
            status = "approved"
        return cls(
            name=name,
            owner_id=int(d.get("owner_id") or 0),
            command=[str(x) for x in cmd],
            workdir=wd,
            auto_restart=bool(d.get("auto_restart", True)),
            max_ram_mb=int(d.get("max_ram_mb") or DEFAULT_BOT_RAM_MB),
            max_cpu=int(d.get("max_cpu") or DEFAULT_BOT_CPU),
            env={str(k): str(v) for k, v in env_raw.items()},
            source_file=str(d.get("source_file") or ""),
            added_at=float(d.get("added_at") or time.time()),
            approval_status=status,
        )


# =========================================================
# STORE
# =========================================================
class Store:
    def __init__(self):
        self.owner_id: int = 0
        self.admins: List[int] = []
        self.stop_children_on_exit: bool = True
        self.force_join_enabled: bool = False
        self.force_channels: List[dict] = []
        self.support_url: str = ""
        self.request_contact_url: str = ""
        self.key_requests_enabled: bool = True
        self.key_requests: List[dict] = []
        self.bot_approvals: List[dict] = []
        self.users: Dict[int, User] = {}
        self.keys: Dict[str, dict] = {}
        self.bots: Dict[str, BotEntry] = {}
        self.state: Dict[str, Any] = {"bots": {}}
        self.load()

    def load(self):
        raw = safe_read_json(CONFIG_PATH, {}) or {}
        if not isinstance(raw, dict):
            raw = {}
        self.owner_id = int(raw.get("owner_id") or 0)
        self.admins = [int(x) for x in (raw.get("admins") or []) if str(x).lstrip("-").isdigit()]
        self.stop_children_on_exit = bool(raw.get("stop_children_on_exit", True))
        self.force_join_enabled = bool(raw.get("force_join_enabled", False))
        chans = raw.get("force_channels")
        self.force_channels = [c for c in chans if isinstance(c, dict) and c.get("chat")] if isinstance(chans, list) else []
        self.support_url = str(raw.get("support_url") or "").strip()
        self.request_contact_url = str(raw.get("request_contact_url") or "").strip()
        self.key_requests_enabled = bool(raw.get("key_requests_enabled", True))
        reqs = raw.get("key_requests")
        self.key_requests = [r for r in reqs if isinstance(r, dict) and r.get("id")] if isinstance(reqs, list) else []
        bapps = raw.get("bot_approvals")
        self.bot_approvals = [r for r in bapps if isinstance(r, dict) and r.get("id")] if isinstance(bapps, list) else []
        for uid_s, ud in (raw.get("users") or {}).items():
            if str(uid_s).lstrip("-").isdigit():
                u = User.from_dict(int(uid_s), ud)
                self.users[u.user_id] = u
        self.keys = raw.get("keys") if isinstance(raw.get("keys"), dict) else {}
        for k in self.keys.values():
            if isinstance(k, dict) and not k.get("max_cpu"):
                k["max_cpu"] = DEFAULT_BOT_CPU
        for n, bd in (raw.get("bots") or {}).items():
            try:
                b = BotEntry.from_dict(str(n), bd)
                self.bots[b.name] = b
            except Exception:
                log.warning("Skipping invalid bot entry %r in config", n)
        st = safe_read_json(STATE_PATH, {}) or {}
        if isinstance(st, dict) and isinstance(st.get("bots"), dict):
            self.state = st

    def save(self):
        data = {
            "version": 9,
            "owner_id": self.owner_id,
            "admins": self.admins,
            "stop_children_on_exit": self.stop_children_on_exit,
            "force_join_enabled": self.force_join_enabled,
            "force_channels": self.force_channels,
            "support_url": self.support_url,
            "request_contact_url": self.request_contact_url,
            "key_requests_enabled": self.key_requests_enabled,
            "key_requests": self.key_requests[-100:],
            "bot_approvals": self.bot_approvals[-200:],
            "users": {str(uid): u.to_dict() for uid, u in self.users.items()},
            "keys": self.keys,
            "bots": {n: b.to_dict() for n, b in self.bots.items()},
        }
        atomic_write_json(CONFIG_PATH, data)

    def add_key_request(self, user: User, note: str = "") -> dict:
        rid = secrets.token_hex(4).upper()
        req = {
            "id": rid,
            "user_id": user.user_id,
            "username": user.username or "",
            "note": (note or "").strip()[:180],
            "created_at": time.time(),
            "status": "pending",
            "handled_by": None,
        }
        # Avoid spamming multiple pending requests from the same user
        self.key_requests = [
            r for r in self.key_requests
            if not (r.get("user_id") == user.user_id and r.get("status") == "pending")
        ]
        self.key_requests.append(req)
        self.save()
        return req

    def pending_key_requests(self) -> List[dict]:
        return [r for r in self.key_requests if r.get("status") == "pending"]

    def get_key_request(self, rid: str) -> Optional[dict]:
        for r in self.key_requests:
            if r.get("id") == rid:
                return r
        return None

    def resolve_key_request(self, rid: str, status: str, admin_id: int) -> Optional[dict]:
        r = self.get_key_request(rid)
        if not r:
            return None
        r["status"] = status
        r["handled_by"] = admin_id
        r["handled_at"] = time.time()
        self.save()
        return r

    def approval_status_for_bot(self, entry: BotEntry) -> str:
        if self.is_admin(entry.owner_id):
            return "approved"
        st = str(getattr(entry, "approval_status", "approved") or "approved").lower()
        return st if st in ("approved", "pending", "rejected") else "approved"

    def add_bot_approval(self, user: User, entry: BotEntry, source: str = "upload") -> dict:
        aid = secrets.token_hex(4).upper()
        req = {
            "id": aid,
            "bot_name": entry.name,
            "owner_id": int(user.user_id),
            "username": user.username or "",
            "source": str(source or "upload")[:32],
            "source_file": str(entry.source_file or "")[:120],
            "created_at": time.time(),
            "status": "pending",
            "handled_by": None,
            "handled_at": None,
        }
        # Replace any older pending approval item for the same bot
        self.bot_approvals = [
            r for r in self.bot_approvals
            if not (r.get("bot_name") == entry.name and r.get("status") == "pending")
        ]
        self.bot_approvals.append(req)
        self.save()
        return req

    def pending_bot_approvals(self) -> List[dict]:
        return [
            r for r in self.bot_approvals
            if r.get("status") == "pending" and r.get("bot_name") in self.bots
        ]

    def get_bot_approval(self, aid: str) -> Optional[dict]:
        for r in self.bot_approvals:
            if r.get("id") == aid:
                return r
        return None

    def get_pending_approval_for_bot(self, bot_name: str) -> Optional[dict]:
        for r in reversed(self.bot_approvals):
            if r.get("bot_name") == bot_name and r.get("status") == "pending":
                return r
        return None

    def resolve_bot_approval(self, aid: str, status: str, admin_id: Optional[int]) -> Optional[dict]:
        r = self.get_bot_approval(aid)
        if not r:
            return None
        r["status"] = status
        r["handled_by"] = admin_id
        r["handled_at"] = time.time()
        self.save()
        return r

    def save_state(self):
        atomic_write_json(STATE_PATH, self.state)

    def is_admin(self, uid: int) -> bool:
        return int(uid) == self.owner_id or int(uid) in self.admins

    def _new_user(self, uid: int, username: str = "") -> User:
        adm = self.is_admin(uid)
        return User(
            user_id=int(uid), username=username, is_admin=adm,
            plan_name="owner" if int(uid) == self.owner_id else ("admin" if adm else "none"),
        )

    def bootstrap_owner(self, uid: int, username: str = "") -> User:
        changed = False
        if not self.owner_id:
            self.owner_id = int(uid)
            changed = True
        if self.is_admin(uid) and int(uid) not in self.admins and int(uid) != self.owner_id:
            self.admins.append(int(uid))
            changed = True
        if int(uid) == self.owner_id and int(uid) not in self.admins:
            self.admins.append(int(uid))
            changed = True
        u = self.users.get(int(uid))
        if not u:
            u = self._new_user(uid, username)
            self.users[int(uid)] = u
            changed = True
        elif self.is_admin(uid) and not u.is_admin:
            u.is_admin = True
            changed = True
        if changed:
            self.save()
        return u

    def get_or_create(self, uid: int, username: str = "") -> User:
        uid = int(uid)
        u = self.users.get(uid)
        if u:
            if username and u.username != username:
                u.username = username
            return u
        u = self._new_user(uid, username)
        self.users[uid] = u
        self.save()
        return u

    def usage(self, uid: int, exclude: Optional[str] = None) -> Tuple[int, int]:
        bs = [b for b in self.bots.values() if b.owner_id == int(uid) and b.name != exclude]
        return len(bs), sum(int(b.max_ram_mb) for b in bs)

    def cpu_usage(self, uid: int, exclude: Optional[str] = None) -> int:
        bs = [b for b in self.bots.values() if b.owner_id == int(uid) and b.name != exclude]
        return sum(int(b.max_cpu) for b in bs)

    def ram_remaining(self, user: User, exclude: Optional[str] = None) -> Optional[int]:
        q = user.quota()
        if q.unlimited:
            return None
        _, used = self.usage(user.user_id, exclude)
        return q.max_ram_mb - used

    def cpu_remaining(self, user: User, exclude: Optional[str] = None) -> Optional[int]:
        q = user.quota()
        if q.unlimited:
            return None
        return q.max_cpu - self.cpu_usage(user.user_id, exclude)

    def check_ram(self, user: User, ram_mb: int, exclude: Optional[str] = None) -> Tuple[bool, str]:
        if ram_mb < MIN_BOT_RAM_MB or ram_mb > MAX_BOT_RAM_MB:
            return False, f"RAM per bot must be between {MIN_BOT_RAM_MB} and {MAX_BOT_RAM_MB} MB (got {ram_mb} MB)."
        q = user.quota()
        if q.unlimited:
            return True, ""
        n, used = self.usage(user.user_id, exclude)
        free = q.max_ram_mb - used
        if ram_mb > free:
            return False, (
                f"Not enough RAM quota.\n"
                f"Requested: {ram_mb} MB | Available: {max(0, free)} MB\n"
                f"Pool: {q.max_ram_mb} MB ({used} MB allocated to {n} other bot(s))."
            )
        return True, ""

    def check_cpu(self, user: User, cpu_pct: int, exclude: Optional[str] = None) -> Tuple[bool, str]:
        if cpu_pct < MIN_BOT_CPU or cpu_pct > MAX_BOT_CPU:
            return False, f"CPU limit per bot must be between {MIN_BOT_CPU}% and {MAX_BOT_CPU}% (got {cpu_pct}%)."
        q = user.quota()
        if q.unlimited:
            return True, ""
        n, _ = self.usage(user.user_id, exclude)
        used = self.cpu_usage(user.user_id, exclude)
        free = q.max_cpu - used
        if cpu_pct > free:
            return False, (
                f"Not enough CPU quota.\n"
                f"Requested: {cpu_pct}% | Available: {max(0, free)}%\n"
                f"Pool: {q.max_cpu}% ({used}% allocated to {n} other bot(s))."
            )
        return True, ""

    def check_slot(self, user: User) -> Tuple[bool, str]:
        q = user.quota()
        if q.unlimited:
            return True, ""
        n, _ = self.usage(user.user_id)
        if n >= q.max_bots:
            return False, f"Bot slot limit reached ({n}/{q.max_bots}). Delete a bot or redeem a larger plan key."
        return True, ""

    def check_new_bot(self, user: User, name: str, ram_mb: int, cpu_pct: Optional[int] = None) -> Tuple[bool, str]:
        if user.is_banned:
            return False, "Your account is banned."
        if not user.has_access():
            return False, "No active plan. Tap Redeem Key to activate access."
        existing = self.bots.get(name)
        if existing:
            who = "You already have" if existing.owner_id == user.user_id else "Another user already has"
            return False, f"{who} a bot named '{name}'. Choose a different name."
        ok, msg = self.check_slot(user)
        if not ok:
            return False, msg
        ok, msg = self.check_ram(user, ram_mb)
        if not ok:
            return False, msg
        if cpu_pct is not None:
            return self.check_cpu(user, cpu_pct)
        return True, ""

    def default_upload_ram(self, user: User) -> Tuple[Optional[int], str]:
        free = self.ram_remaining(user)
        if free is None:
            return DEFAULT_BOT_RAM_MB, ""
        if free >= MIN_BOT_RAM_MB:
            return free, f"Assigned exact remaining RAM from your key pool ({free} MB). Adjust anytime in Info → Set RAM."
        q = user.quota()
        return None, f"No RAM quota left ({max(0, free)} MB free of {q.max_ram_mb} MB). Minimum required: {MIN_BOT_RAM_MB} MB."

    def default_upload_cpu(self, user: User) -> Tuple[Optional[int], str]:
        free = self.cpu_remaining(user)
        if free is None:
            return DEFAULT_BOT_CPU, ""
        if free >= MIN_BOT_CPU:
            return free, f"Assigned exact remaining CPU from your key pool ({free}%). Adjust anytime in Info → Set CPU."
        q = user.quota()
        return None, f"No CPU quota left ({max(0, free)}% free of {q.max_cpu}%). Minimum required: {MIN_BOT_CPU}%."


STORE = Store()


# =========================================================
# SECURITY / ISOLATION
# =========================================================
def sanitize_child_env(entry_env: Dict[str, str]) -> Dict[str, str]:
    clean = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/home/container"),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
        "TERM": os.environ.get("TERM", "xterm-256color"),
        "TZ": os.environ.get("TZ", "UTC"),
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "MALLOC_ARENA_MAX": "2",
    }
    for k, v in (entry_env or {}).items():
        ks, vs = str(k).strip(), str(v)
        if not ks or ks in FORBIDDEN_CHILD_ENV_KEYS:
            continue
        if TOKEN and TOKEN in vs:
            continue
        clean[ks] = vs
    return clean


def scan_text_leak(text: str, check_code_risks: bool = True) -> Tuple[bool, str]:
    if not text:
        return False, ""
    if TOKEN and TOKEN in text:
        return True, "contains Host Bot token"
    for ref in FORBIDDEN_FILE_REFS:
        if ref in text:
            return True, f"references Host internal file ({ref})"
    if check_code_risks:
        for pat, reason in DANGEROUS_CODE_PATTERNS:
            if pat.search(text):
                return True, f"security block: {reason}"
    return False, ""


def scan_file_leak(path: Path) -> Tuple[bool, str]:
    try:
        if not path.exists() or not path.is_file() or path.stat().st_size > 2_000_000:
            return False, ""
        return scan_text_leak(path.read_text(encoding="utf-8", errors="ignore"), check_code_risks=True)
    except Exception:
        return False, ""


def format_security_report(res: Dict[str, Any]) -> str:
    accepted = len(res.get("added") or []) + len(res.get("replaced") or [])
    skipped = res.get("skipped") or []
    lines = [f"🛡 <b>ZIP Security Check:</b> {accepted} clean file(s) extracted."]
    if skipped:
        lines.append(f"⛔ <b>Blocked ({len(skipped)}):</b>")
        for fn, why in skipped[:6]:
            lines.append(f"  • <code>{esc(str(fn)[:38])}</code> — {esc(str(why)[:60])}")
        if len(skipped) > 6:
            lines.append(f"  • <i>…and {len(skipped) - 6} more blocked item(s).</i>")
    if res.get("aborted"):
        lines.append(f"⚠️ {esc(res['aborted'])}")
    return "\n".join(lines)


def normalize_url_or_handle(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    if s.startswith("@") and len(s) > 2:
        u = re.sub(r"[^A-Za-z0-9_]", "", s[1:])
        return f"https://t.me/{u}" if u else ""
    if s.startswith(("https://", "http://")):
        return s[:200]
    if re.match(r"^[A-Za-z0-9_]{4,}$", s):
        return f"https://t.me/{s}"
    return ""


def isolated_bot_dir(owner_id: int, bot_name: str) -> Path:
    d = HOSTED_DIR / str(owner_id) / bot_name
    d.mkdir(parents=True, exist_ok=True)
    return d


def validate_workdir(workdir: str, owner_id: int, bot_name: str) -> Tuple[bool, str]:
    try:
        p = Path(workdir).resolve()
    except Exception:
        return False, "Invalid path."
    if not p.exists() or not p.is_dir():
        return False, f"Folder does not exist: {workdir}"
    if p == BASE_DIR.resolve():
        return False, "Host root is not allowed as a bot workdir."
    for forbidden in (DATA_DIR.resolve(), LOGS_DIR.resolve(), TMP_DIR.resolve()):
        if p == forbidden or forbidden in p.parents:
            return False, f"Protected internal folder: {forbidden.name}"
    if (p / "app.py").exists() and (p / "host_config.json").exists():
        return False, "That folder belongs to the host bot."
    allowed_parent = (HOSTED_DIR / str(owner_id)).resolve()
    if p != allowed_parent and allowed_parent not in p.parents:
        return False, f"Workdir must be inside: {allowed_parent}"
    return True, ""


# =========================================================
# FILE MANAGER
# =========================================================
def bot_root(entry: BotEntry) -> Tuple[Optional[Path], str]:
    ok, err = validate_workdir(entry.workdir, entry.owner_id, entry.name)
    if not ok:
        return None, err
    return Path(entry.workdir).resolve(), ""


def safe_join(root: Path, rel: str) -> Optional[Path]:
    rel = (rel or "").replace("\\", "/").strip()
    if not rel or rel.startswith("/"):
        return None
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    root = root.resolve()
    cur = root
    for p in parts:
        cur = cur / p
        if cur.is_symlink():
            return None
    try:
        resolved = cur.resolve()
    except Exception:
        return None
    if resolved != root and root not in resolved.parents:
        return None
    return resolved


def clean_rel_parts(raw: str) -> Optional[List[str]]:
    raw = (raw or "").replace("\\", "/")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        return None
    parts: List[str] = []
    for p in raw.split("/"):
        p = p.strip()
        if p in ("", "."):
            continue
        if p == "..":
            return None
        parts.append(re.sub(r"[^A-Za-z0-9._-]", "_", p)[:80])
    if not parts or len(parts) > 8:
        return None
    return parts


def is_allowed_upload(name: str, allow_zip: bool = False) -> bool:
    low = name.lower()
    ext = Path(low).suffix
    if ext == ".zip":
        return allow_zip
    return ext in ALLOWED_EXTS or low in ALLOWED_NAMES


def is_text_name(name: str) -> bool:
    low = name.lower()
    return Path(low).suffix in TEXT_EXTS or low in ALLOWED_NAMES


def iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink())
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            try:
                if p.is_symlink() or not p.is_file():
                    continue
            except OSError:
                continue
            yield p, p.relative_to(root).as_posix()


def list_files(root: Path) -> List[dict]:
    out: List[dict] = []
    for p, rel in iter_files(root):
        try:
            st = p.stat()
        except OSError:
            continue
        out.append({"rel": rel, "size": st.st_size, "mtime": st.st_mtime})
        if len(out) >= MAX_LIST_FILES:
            break
    out.sort(key=lambda x: x["rel"].lower())
    return out


def dir_size(root: Path) -> int:
    total = 0
    for p, _ in iter_files(root):
        try:
            total += p.stat().st_size
        except OSError:
            pass
    return total


def file_tag(rel: str) -> str:
    return hashlib.sha1(rel.encode("utf-8", errors="replace")).hexdigest()[:6]


def store_upload_file(root: Path, fname: str, tmp_path: Path) -> Tuple[str, str]:
    target = safe_join(root, fname)
    if target is None:
        return "skipped", "unsafe file name"
    if target.exists() and target.is_dir():
        return "skipped", "a folder with that name exists"
    size = tmp_path.stat().st_size
    old = target.stat().st_size if target.exists() else 0
    if dir_size(root) - old + size > MAX_BOT_DIR_BYTES:
        return "skipped", f"storage cap reached ({fmt_bytes(MAX_BOT_DIR_BYTES)} per bot)"
    if is_text_name(fname):
        leaked, reason = scan_file_leak(tmp_path)
        if leaked:
            return "skipped", reason
    existed = target.exists()
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(tmp_path), str(target))
    try:
        os.chmod(target, 0o644)
    except OSError:
        pass
    return ("replaced" if existed else "added"), ""


def extract_zip_safe(zip_path: Path, root: Path) -> Dict[str, Any]:
    res: Dict[str, Any] = {"added": [], "replaced": [], "skipped": [], "aborted": ""}
    budget = MAX_BOT_DIR_BYTES - dir_size(root)
    with zipfile.ZipFile(zip_path) as zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if len(infos) > MAX_ZIP_FILES:
            raise ValueError(f"ZIP has too many files ({len(infos)} > {MAX_ZIP_FILES}).")
        declared = sum(int(i.file_size) for i in infos)
        if declared > budget:
            raise ValueError(f"ZIP too large ({fmt_bytes(declared)}); only {fmt_bytes(max(0, budget))} free.")
        parsed = [(i, clean_rel_parts(i.filename)) for i in infos]
        valid = [p for _, p in parsed if p]
        if valid and all(len(p) > 1 for p in valid) and len({p[0] for p in valid}) == 1:
            parsed = [(i, p[1:] if p else None) for i, p in parsed]
        total = 0
        for info, parts in parsed:
            shown = info.filename
            if parts is None:
                res["skipped"].append((shown, "unsafe path"))
                continue
            if any(p in SKIP_DIRS or p == ".DS_Store" for p in parts):
                continue
            # Reject symlinks, FIFOs, devices & other special POSIX file modes
            mode = (info.external_attr >> 16) & 0o170000
            if mode not in (0, 0o100000):
                res["skipped"].append((shown, "symlink/special file blocked"))
                continue
            if info.flag_bits & 0x1:
                res["skipped"].append((shown, "encrypted entry blocked"))
                continue
            name = parts[-1]
            low_name = name.lower()
            ext = Path(low_name).suffix
            if low_name.startswith(".") and low_name not in ALLOWED_NAMES:
                res["skipped"].append((shown, "hidden dotfile blocked"))
                continue
            if ext in NESTED_ARCHIVE_EXTS:
                res["skipped"].append((shown, "nested archive blocked"))
                continue
            if ext in BLOCKED_EXEC_EXTS:
                res["skipped"].append((shown, "binary/executable blocked"))
                continue
            if not is_allowed_upload(name):
                res["skipped"].append((shown, "file type not allowed"))
                continue
            if int(info.file_size) > MAX_ZIP_SINGLE_FILE_BYTES:
                res["skipped"].append((shown, f"file exceeds {fmt_bytes(MAX_ZIP_SINGLE_FILE_BYTES)}"))
                continue
            if info.file_size > 1_000_000 and (info.file_size / max(1, info.compress_size)) > MAX_ZIP_RATIO:
                res["skipped"].append((shown, "zip-bomb ratio blocked"))
                continue
            rel = "/".join(parts)
            target = safe_join(root, rel)
            if target is None or (target.exists() and target.is_dir()):
                res["skipped"].append((shown, "unsafe path"))
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            part_file = target.with_name(target.name + ".part")
            try:
                written = 0
                with zf.open(info) as src, open(part_file, "wb") as dst:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        total += len(chunk)
                        if written > MAX_ZIP_SINGLE_FILE_BYTES:
                            raise ValueError("single file exceeded limit")
                        if total > budget:
                            raise OverflowError("storage cap reached")
                        if written > 1_000_000 and (written / max(1, info.compress_size)) > MAX_ZIP_RATIO:
                            raise ValueError("zip-bomb ratio exceeded")
                        dst.write(chunk)
                if is_text_name(name):
                    leaked, reason = scan_file_leak(part_file)
                    if leaked:
                        part_file.unlink(missing_ok=True)
                        res["skipped"].append((rel, reason))
                        continue
                existed = target.exists()
                os.replace(part_file, target)
                try:
                    os.chmod(target, 0o644)
                except OSError:
                    pass
                res["replaced" if existed else "added"].append(rel)
            except OverflowError:
                part_file.unlink(missing_ok=True)
                res["aborted"] = f"Stopped: storage cap of {fmt_bytes(MAX_BOT_DIR_BYTES)} reached."
                break
            except Exception as e:
                part_file.unlink(missing_ok=True)
                res["skipped"].append((rel, f"blocked: {e}"))
    return res


def guess_entry_file(root: Path) -> Optional[str]:
    for cand in ENTRY_CANDIDATES:
        if (root / cand).is_file():
            return cand
    pys = [p.name for p in root.glob("*.py") if p.is_file()]
    return pys[0] if len(pys) == 1 else None


def make_archive(sources: List[Tuple[Path, str]], fmt: str, out_path: Path, extra: Optional[Dict[str, str]] = None) -> int:
    count = 0
    extra = extra or {}
    if fmt == "zip":
        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for root, prefix in sources:
                for p, rel in iter_files(root):
                    zf.write(p, arcname=f"{prefix}/{rel}" if prefix else rel)
                    count += 1
            for arc, text in extra.items():
                zf.writestr(arc, text)
    else:
        with tarfile.open(out_path, "w:gz") as tar:
            for root, prefix in sources:
                for p, rel in iter_files(root):
                    tar.add(p, arcname=f"{prefix}/{rel}" if prefix else rel, recursive=False)
                    count += 1
            for arc, text in extra.items():
                raw = text.encode("utf-8")
                ti = tarfile.TarInfo(arc)
                ti.size = len(raw)
                ti.mtime = int(time.time())
                tar.addfile(ti, io.BytesIO(raw))
    return count


def delete_bot_files(entry: BotEntry) -> Tuple[bool, str]:
    root, err = bot_root(entry)
    if root is None:
        return False, err
    owner_root = (HOSTED_DIR / str(entry.owner_id)).resolve()
    if root == owner_root or owner_root not in root.parents:
        return False, "Not an isolated bot folder."
    for other in STORE.bots.values():
        if other.name != entry.name and Path(other.workdir).resolve() == root:
            return False, f"Folder is shared with '{other.name}'."
    try:
        shutil.rmtree(root)
        return True, ""
    except Exception as e:
        return False, str(e)


def _per_bot_backup_id(rel_posix: str) -> str:
    return hashlib.sha1(rel_posix.encode("utf-8")).hexdigest()[:12]


def create_per_bot_backup(entry: BotEntry, trigger: str = "upload") -> Tuple[Optional[Path], str]:
    """Create a persistent host-side archive inside BACKUP_DIR / 'per_bot' / <owner_id>.

    This backup is independent of the live bot folder and is never deleted when a user
    removes the bot (including 'Bot + Files'). Never stores raw env values or secrets.
    """
    try:
        owner_dir = PER_BOT_BACKUP_DIR / str(int(entry.owner_id))
        owner_dir.mkdir(parents=True, exist_ok=True)
        base = PER_BOT_BACKUP_DIR.resolve()
        if base not in owner_dir.resolve().parents:
            return None, "Invalid per-bot backup destination."
        safe_name = sanitize_filename(entry.name) or "bot"
        ts = time.strftime("%Y%m%d_%H%M%S")
        out = owner_dir / f"{safe_name}_{ts}.tar.gz"
        seq = 1
        while out.exists():
            out = owner_dir / f"{safe_name}_{ts}_{seq}.tar.gz"
            seq += 1
        tmp = owner_dir / f".{out.name}.{secrets.token_hex(3)}.tmp"

        sources: List[Tuple[Path, str]] = []
        root, _ = bot_root(entry)
        if root is not None and root.is_dir():
            sources.append((root, entry.name))

        meta = json.dumps(
            {
                "created_at": fmt_ts(time.time()),
                "created_ts": time.time(),
                "trigger": str(trigger or "upload"),
                "owner_id": int(entry.owner_id),
                "bot_name": entry.name,
                "command": shlex.join(entry.command),
                "ram_limit_mb": int(entry.max_ram_mb),
                "cpu_limit_pct": int(entry.max_cpu or DEFAULT_BOT_CPU),
                "auto_restart": bool(entry.auto_restart),
                "source_file": entry.source_file,
                "approval_status": STORE.approval_status_for_bot(entry),
                "env_keys": sorted(entry.env.keys()),
            },
            indent=2,
        )
        try:
            make_archive(sources, "tar.gz", tmp, {"_backup_info.json": meta})
            os.replace(tmp, out)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise
        return out, ""
    except Exception as e:
        log.exception("per-bot auto-backup failed for %s", entry.name)
        return None, str(e)


def list_per_bot_backups() -> List[dict]:
    """List all preserved per-bot backup archives safely (ignoring symlinks)."""
    items: List[dict] = []
    try:
        base = PER_BOT_BACKUP_DIR.resolve()
        if not base.is_dir():
            return []
        for p in base.rglob("*"):
            if p.is_symlink() or not p.is_file():
                continue
            lname = p.name.lower()
            if not (lname.endswith(".tar.gz") or lname.endswith(".zip")):
                continue
            try:
                rp = p.resolve()
            except Exception:
                continue
            if base not in rp.parents:
                continue
            rel = rp.relative_to(base)
            rel_posix = rel.as_posix()
            parts = rel.parts
            owner_id = int(parts[0]) if len(parts) >= 2 and parts[0].lstrip("-").isdigit() else 0
            fname = p.name
            stem = fname[:-7] if lname.endswith(".tar.gz") else fname[:-4]
            m = re.match(r"^(.+?)_(\d{8}_\d{6})(?:_\d+)?$", stem)
            bot_name = m.group(1) if m else stem
            try:
                st = rp.stat()
            except Exception:
                continue
            items.append({
                "id": _per_bot_backup_id(rel_posix),
                "path": rp,
                "rel": rel_posix,
                "filename": fname,
                "owner_id": owner_id,
                "bot_name": bot_name,
                "size": int(st.st_size),
                "mtime": float(st.st_mtime),
                "active": bot_name in STORE.bots,
            })
    except Exception:
        log.exception("failed listing per-bot backups")
    items.sort(key=lambda x: x["mtime"], reverse=True)
    return items


def resolve_per_bot_backup(bid: str) -> Optional[dict]:
    for item in list_per_bot_backups():
        if item["id"] == bid:
            return item
    return None


# =========================================================
# PROCESS MANAGER
# =========================================================
class ProcessManager:
    def __init__(self):
        self._locks: Dict[str, asyncio.Lock] = {}
        self._watch_tasks: Dict[str, asyncio.Task] = {}
        self._pending: Dict[str, asyncio.Task] = {}
        self._watchdog: Optional[asyncio.Task] = None
        self._shutting_down = False
        self._cpu_samples: Dict[str, Tuple[int, float, int]] = {}  # name -> (pgid, mono_ts, ticks)
        self._cpu_pct: Dict[str, float] = {}
        self._cpu_throttled: Dict[str, bool] = {}
        self._throttle_hits: Dict[str, int] = {}

    def _reset_cpu(self, name: str):
        self._cpu_samples.pop(name, None)
        self._cpu_pct.pop(name, None)
        self._cpu_throttled.pop(name, None)

    def _lock(self, name: str) -> asyncio.Lock:
        if name not in self._locks:
            self._locks[name] = asyncio.Lock()
        return self._locks[name]

    def log_path(self, name: str) -> Path:
        return LOGS_DIR / f"{name}.log"

    def _st(self, name: str, create: bool = True) -> Optional[dict]:
        bots = STORE.state.setdefault("bots", {})
        st = bots.get(name)
        if st is None:
            if not create:
                return None
            st = {}
            bots[name] = st
        defaults = {
            "pid": None, "pgid": None, "started_at": None,
            "manual_stop": False, "restarts": 0, "restart_times": [],
            "last_exit_code": None, "last_exit_at": None,
            "last_error": "", "cmd": [], "workdir": "",
            "peak_mem_kb": 0, "peak_cpu_pct": 0.0,
        }
        for k, v in defaults.items():
            st.setdefault(k, v)
        return st

    async def _spawn(self, entry: BotEntry):
        lp = self.log_path(entry.name)
        try:
            if lp.exists() and lp.stat().st_size > LOG_ROTATE_BYTES:
                old = lp.with_name(lp.name + ".1")
                if old.exists():
                    old.unlink()
                lp.rename(old)
        except Exception:
            pass
        if entry.source_file:
            src = Path(entry.workdir) / entry.source_file
            leaked, reason = scan_file_leak(src)
            if leaked:
                raise RuntimeError(reason)
        env = sanitize_child_env(entry.env)
        env["PORT"] = env.get("PORT", "0")
        if os.environ.get("SERVER_PORT"):
            env["SERVER_PORT"] = os.environ["SERVER_PORT"]
        with open(lp, "ab", buffering=0) as out:
            proc = await asyncio.create_subprocess_exec(
                *entry.command,
                cwd=entry.workdir,
                env=env,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=out,
                stderr=asyncio.subprocess.STDOUT,
                start_new_session=True,
            )
        return proc

    def _start_watcher(self, name: str, proc):
        old = self._watch_tasks.pop(name, None)
        if old and not old.done():
            old.cancel()
        t = asyncio.create_task(self._watch_process(name, proc))
        self._watch_tasks[name] = t
        t.add_done_callback(lambda x, n=name: self._watch_tasks.pop(n, None) if self._watch_tasks.get(n) is x else None)

    async def _watch_process(self, name: str, proc):
        try:
            rc = await proc.wait()
        except asyncio.CancelledError:
            return
        await self._handle_exit(name, proc.pid, rc)

    def _start_adopt_watcher(self, name: str, pid: int):
        old = self._watch_tasks.pop(name, None)
        if old and not old.done():
            old.cancel()
        self._watch_tasks[name] = asyncio.create_task(self._watch_adopted(name, pid))

    async def _watch_adopted(self, name: str, pid: int):
        try:
            while True:
                await asyncio.sleep(3)
                if not pid_alive(pid):
                    break
        except asyncio.CancelledError:
            return
        await self._handle_exit(name, pid, None)

    def _cancel_pending(self, name: str):
        t = self._pending.pop(name, None)
        if t and not t.done():
            t.cancel()

    async def _handle_exit(self, name: str, pid: int, rc):
        async with self._lock(name):
            st = self._st(name)
            if not st or st.get("pid") != pid:
                return
            st["pid"] = None
            st["pgid"] = None
            st["last_exit_code"] = rc
            st["last_exit_at"] = time.time()
            self._reset_cpu(name)
            if self._shutting_down:
                STORE.save_state()
                return
            err = (
                "Killed (137) — possible RAM limit / OOM"
                if rc in (137, -9)
                else (f"Exited with code {rc}" if rc is not None else "Process ended unexpectedly")
            )
            if not st.get("manual_stop"):
                if not str(st.get("last_error") or "").startswith("OOM:"):
                    st["last_error"] = err
                else:
                    err = st["last_error"]
            STORE.save_state()
            entry = STORE.bots.get(name)
            if entry and entry.auto_restart and not st.get("manual_stop"):
                self._schedule_restart(name, entry, st, err)

    def _schedule_restart(self, name: str, entry: BotEntry, st: dict, reason: str):
        if self.access_denied_reason(entry):
            return
        now = time.time()
        times = [float(t) for t in st.get("restart_times", []) if now - float(t) < RESTART_WINDOW]
        if len(times) >= RESTART_MAX:
            st["restart_times"] = times
            st["last_error"] = f"Restart limit reached ({reason})"
            STORE.save_state()
            return
        times.append(now)
        st["restart_times"] = times
        st["restarts"] = int(st.get("restarts", 0)) + 1
        st["last_error"] = reason
        STORE.save_state()
        delay = min(2 * (2 ** (len(times) - 1)), 30)
        self._cancel_pending(name)
        self._pending[name] = asyncio.create_task(self._delayed_restart(name, delay))

    async def _delayed_restart(self, name: str, delay: float):
        try:
            await asyncio.sleep(delay)
        except asyncio.CancelledError:
            return
        self._pending.pop(name, None)
        if self._shutting_down:
            return
        entry = STORE.bots.get(name)
        if not entry or not entry.auto_restart:
            return
        if self.access_denied_reason(entry):
            return
        st = self._st(name, False) or {}
        if st.get("manual_stop") or (st.get("pid") and pid_alive(st["pid"])):
            return
        await self.start(name, by="auto-restart")

    @staticmethod
    def access_denied_reason(entry: BotEntry) -> str:
        if STORE.is_admin(entry.owner_id):
            return ""
        owner = STORE.users.get(entry.owner_id)
        if owner is not None:
            if owner.is_banned:
                return "Owner is banned."
            if not owner.has_access():
                return "Owner has no active plan (expired or revoked)."
        ap = STORE.approval_status_for_bot(entry)
        if ap == "pending":
            return "Pending admin approval."
        if ap == "rejected":
            return "Rejected by admin."
        return ""

    def user_live_mb(self, uid: int) -> float:
        total = 0.0
        for b in STORE.bots.values():
            if b.owner_id != int(uid):
                continue
            st = self._st(b.name, False) or {}
            pid = st.get("pid")
            if pid and pid_alive(pid):
                kb = bot_mem_kb(pid, st.get("pgid"))
                if kb:
                    total += kb / 1024
        return total

    def user_live_cpu(self, uid: int) -> float:
        total = 0.0
        for b in STORE.bots.values():
            if b.owner_id != int(uid):
                continue
            st = self._st(b.name, False) or {}
            pid = st.get("pid")
            if pid and pid_alive(pid):
                total += float(self._cpu_pct.get(b.name, 0.0))
        return total

    def total_live_cpu(self) -> float:
        total = 0.0
        for b in STORE.bots.values():
            st = self._st(b.name, False) or {}
            pid = st.get("pid")
            if pid and pid_alive(pid):
                total += float(self._cpu_pct.get(b.name, 0.0))
        return total

    async def start(self, name: str, by: str = "user") -> Tuple[bool, str]:
        entry = STORE.bots.get(name)
        if not entry:
            return False, f"Bot '{name}' not found."
        ok_wd, wd_err = validate_workdir(entry.workdir, entry.owner_id, entry.name)
        if not ok_wd:
            return False, wd_err
        if not entry.command:
            return False, "Empty command."
        denied = self.access_denied_reason(entry)
        if denied:
            return False, denied
        async with self._lock(name):
            st = self._st(name)
            pid = st.get("pid")
            cmd = st.get("cmd") or entry.command
            if pid and pid_alive(pid) and process_matches(pid, cmd):
                return True, f"Already running (PID {pid})."
            if pid and pid_alive(pid):
                st["pid"] = None
                st["pgid"] = None
            self._cancel_pending(name)
            st["manual_stop"] = False
            STORE.save_state()
            try:
                proc = await self._spawn(entry)
            except Exception as e:
                st["last_error"] = f"Spawn failed: {e}"
                st["last_exit_at"] = time.time()
                STORE.save_state()
                return False, f"Failed to start: {e}"
            st["pid"] = proc.pid
            st["pgid"] = proc.pid
            st["started_at"] = time.time()
            st["last_exit_code"] = None
            st["last_exit_at"] = None
            st["last_error"] = ""
            st["cmd"] = list(entry.command)
            st["workdir"] = entry.workdir
            self._reset_cpu(name)
            self._throttle_hits[name] = 0
            STORE.save_state()
            self._start_watcher(name, proc)
            return True, f"Started {name} (PID {proc.pid})."

    async def _wait_dead(self, pid: int, sec: float) -> bool:
        end = time.time() + max(0.0, sec)
        while time.time() < end:
            if not pid_alive(pid):
                return True
            await asyncio.sleep(0.2)
        return not pid_alive(pid)

    async def _terminate(self, pid: int, pgid: Optional[int], timeout: float = 8.0):
        # Always resume first so a SIGSTOP-throttled process group never stays stuck in 'T' state
        signal_pid_or_group(pid, signal.SIGCONT, pgid)
        signal_pid_or_group(pid, signal.SIGINT, pgid)
        if await self._wait_dead(pid, min(3.0, timeout)):
            return
        signal_pid_or_group(pid, signal.SIGCONT, pgid)
        signal_pid_or_group(pid, signal.SIGTERM, pgid)
        if await self._wait_dead(pid, min(3.0, max(0.5, timeout - 3.0))):
            return
        signal_pid_or_group(pid, signal.SIGKILL, pgid)
        await self._wait_dead(pid, 2.0)

    async def stop(self, name: str, by: str = "user", manual: Optional[bool] = True, timeout: float = 8.0) -> Tuple[bool, str]:
        if not STORE.bots.get(name) and self._st(name, False) is None:
            return False, f"Bot '{name}' not found."
        async with self._lock(name):
            st = self._st(name)
            if manual is not None:
                st["manual_stop"] = bool(manual)
            self._cancel_pending(name)
            pid = st.get("pid")
            pgid = st.get("pgid") or pid
            if not pid:
                self._reset_cpu(name)
                STORE.save_state()
                return True, "Already stopped."
            if pid == os.getpid():
                return False, "Refusing to stop the host bot."
            if not pid_alive(pid):
                st["pid"] = None
                st["pgid"] = None
                self._reset_cpu(name)
                STORE.save_state()
                return True, "Already stopped."
            entry = STORE.bots.get(name)
            cmd = st.get("cmd") or (entry.command if entry else [])
            if cmd and not process_matches(pid, cmd):
                st["pid"] = None
                st["pgid"] = None
                st["last_error"] = "Stale PID cleared"
                self._reset_cpu(name)
                STORE.save_state()
                return True, "Stale PID cleared."
            # Guarantee SIGCONT before termination even if throttled
            signal_pid_or_group(pid, signal.SIGCONT, pgid)
            await self._terminate(pid, pgid, timeout)
            if pid_alive(pid):
                STORE.save_state()
                return False, f"Failed to stop (PID {pid} still alive)."
            st["pid"] = None
            st["pgid"] = None
            st["last_exit_at"] = time.time()
            self._reset_cpu(name)
            STORE.save_state()
            return True, f"Stopped {name}."

    async def restart(self, name: str, by: str = "user") -> Tuple[bool, str]:
        entry = STORE.bots.get(name)
        if entry:
            denied = self.access_denied_reason(entry)
            if denied:
                return False, denied
        ok, msg = await self.stop(name, by=by, manual=True)
        if not ok:
            return False, f"Restart failed: {msg}"
        return await self.start(name, by=by)

    async def remove(self, name: str, by: str = "user", delete_files: bool = False) -> Tuple[bool, str]:
        if not STORE.bots.get(name) and self._st(name, False) is None:
            return False, f"Bot '{name}' not found."
        ok, msg = await self.stop(name, by=by, manual=True)
        if not ok:
            return False, f"Could not stop: {msg}"
        files_note = ""
        entry = STORE.bots.get(name)
        if delete_files and entry:
            okf, errf = await asyncio.to_thread(delete_bot_files, entry)
            files_note = " Files deleted." if okf else f" Files kept ({errf})."
        # Mark any pending approval request for this bot as deleted;
        # intentionally preserve all archives inside BACKUP_DIR / 'per_bot'.
        for r in STORE.bot_approvals:
            if r.get("bot_name") == name and r.get("status") == "pending":
                r["status"] = "deleted"
                r["handled_at"] = time.time()
        STORE.bots.pop(name, None)
        STORE.state.get("bots", {}).pop(name, None)
        self._reset_cpu(name)
        self._throttle_hits.pop(name, None)
        STORE.save()
        STORE.save_state()
        self._cancel_pending(name)
        t = self._watch_tasks.pop(name, None)
        if t and not t.done():
            t.cancel()
        return True, f"Removed {name}.{files_note}"

    def tail_log(self, name: str, lines: int = 80) -> str:
        p = self.log_path(name)
        if not p.exists():
            return ""
        try:
            data = p.read_text(encoding="utf-8", errors="replace").splitlines()
            return "\n".join(data[-max(1, lines):])
        except Exception as e:
            return f"(log read error: {e})"

    def clear_logs(self, name: Optional[str] = None) -> int:
        files = [self.log_path(name)] if name else list(LOGS_DIR.glob("*.log*"))
        cnt = 0
        for p in files:
            try:
                if p.exists():
                    open(p, "wb").close()
                    cnt += 1
            except Exception:
                pass
        return cnt

    def get_status(self, name: str) -> Optional[dict]:
        entry = STORE.bots.get(name)
        if not entry:
            return None
        st = self._st(name, False) or {}
        pid = st.get("pid")
        cmd = st.get("cmd") or entry.command
        running = bool(pid and pid_alive(pid) and process_matches(pid, cmd))
        if running:
            uptime = max(0.0, time.time() - float(st.get("started_at") or time.time()))
            mem = bot_mem_kb(pid, st.get("pgid"))
            if mem and mem > int(st.get("peak_mem_kb") or 0):
                st["peak_mem_kb"] = mem
        else:
            uptime = 0.0
            mem = None
        return {
            "name": name,
            "owner_id": entry.owner_id,
            "running": running,
            "pid": pid if running else None,
            "pgid": st.get("pgid") if running else None,
            "uptime": uptime,
            "restarts": int(st.get("restarts") or 0),
            "auto_restart": bool(entry.auto_restart),
            "max_ram_mb": entry.max_ram_mb,
            "max_cpu": int(entry.max_cpu or DEFAULT_BOT_CPU),
            "cpu_pct": round(float(self._cpu_pct.get(name, 0.0)), 1) if running else 0.0,
            "peak_cpu_pct": round(float(st.get("peak_cpu_pct") or 0.0), 1),
            "cpu_throttled": bool(self._cpu_throttled.get(name, False)) if running else False,
            "throttle_hits": int(self._throttle_hits.get(name, 0)),
            "manual_stop": bool(st.get("manual_stop")),
            "last_exit_code": st.get("last_exit_code"),
            "last_exit_at": st.get("last_exit_at"),
            "last_error": st.get("last_error") or "",
            "command_str": shlex.join(entry.command),
            "workdir": entry.workdir,
            "mem_kb": mem,
            "peak_mem_kb": int(st.get("peak_mem_kb") or 0),
            "env_count": len(entry.env),
            "approval_status": STORE.approval_status_for_bot(entry),
        }

    def list_status(self, owner_id: Optional[int] = None) -> List[dict]:
        entries = [b for b in STORE.bots.values() if owner_id is None or b.owner_id == owner_id]
        return [s for e in sorted(entries, key=lambda x: x.name) if (s := self.get_status(e.name))]

    async def startup(self):
        self._shutting_down = False
        for e in list(STORE.bots.values()):
            st = self._st(e.name)
            pid = st.get("pid")
            cmd = st.get("cmd") or e.command
            if pid and (not pid_alive(pid) or not process_matches(pid, cmd)):
                st["pid"] = None
                st["pgid"] = None
            if st.get("pid") and pid_alive(st["pid"]):
                # Ensure any process left paused from a previous run resumes cleanly
                signal_pid_or_group(st["pid"], signal.SIGCONT, st.get("pgid") or st["pid"])
                self._start_adopt_watcher(e.name, st["pid"])
            elif e.auto_restart and not st.get("manual_stop") and not self.access_denied_reason(e):
                asyncio.create_task(self._delayed_restart(e.name, 1))
        STORE.save_state()
        self._watchdog = asyncio.create_task(self._watchdog_loop())

    async def _throttle_group(self, name: str, pid: int, pgid: int, pause_s: float):
        """Duty-cycle pause a process group with SIGSTOP/SIGCONT; always resumes in finally."""
        pause_s = max(CPU_MIN_THROTTLE_S, min(CPU_MAX_THROTTLE_S, pause_s))
        self._cpu_throttled[name] = True
        self._throttle_hits[name] = int(self._throttle_hits.get(name, 0)) + 1
        try:
            signal_pid_or_group(pid, signal.SIGSTOP, pgid)
            await asyncio.sleep(pause_s)
        finally:
            signal_pid_or_group(pid, signal.SIGCONT, pgid)

    async def _watchdog_loop(self):
        while True:
            try:
                await asyncio.sleep(CPU_WATCHDOG_INTERVAL)
                await self._watchdog_tick()
            except asyncio.CancelledError:
                break
            except Exception:
                log.exception("watchdog error")

    async def _watchdog_tick(self):
        if self._shutting_down:
            return
        now_mono = time.monotonic()
        tick_map = cpu_ticks_by_pgrp(max_age=0.0)
        max_host_pct = host_cpu_count() * 100.0
        to_throttle: List[Tuple[str, int, int, float]] = []
        state_dirty = False

        for name in list(STORE.bots.keys()):
            st = self._st(name, False)
            if not st or not st.get("pid"):
                self._reset_cpu(name)
                continue
            pid = st["pid"]
            pgid = int(st.get("pgid") or pid)
            if not pid_alive(pid):
                await self._handle_exit(name, pid, None)
                continue
            entry = STORE.bots.get(name)
            if not entry:
                continue
            denied = self.access_denied_reason(entry)
            if denied:
                await self.stop(name, by="plan-enforcement", manual=True)
                st2 = self._st(name)
                st2["last_error"] = denied
                STORE.save_state()
                continue
            mem_kb = bot_mem_kb(pid, pgid)
            if mem_kb and entry.max_ram_mb and mem_kb > entry.max_ram_mb * 1024:
                st["manual_stop"] = False
                st["last_error"] = f"OOM: used {mem_kb/1024:.1f} MB > limit {entry.max_ram_mb} MB"
                STORE.save_state()
                signal_pid_or_group(pid, signal.SIGCONT, pgid)
                signal_pid_or_group(pid, signal.SIGKILL, pgid)
                continue
            cmd = st.get("cmd") or entry.command
            if cmd and not process_matches(pid, cmd):
                async with self._lock(name):
                    st2 = self._st(name)
                    if st2.get("pid") == pid and not process_matches(pid, cmd):
                        st2["pid"] = None
                        st2["pgid"] = None
                        st2["last_error"] = "Stale PID cleared"
                        self._reset_cpu(name)
                        STORE.save_state()
                continue

            # ---- Live CPU calculation via /proc/[pid]/stat (utime + stime grouped by pgid) ----
            cur_ticks = bot_cpu_ticks(pid, pgid, tick_map=tick_map)
            if cur_ticks is not None:
                prev = self._cpu_samples.get(name)
                cpu_pct = self._cpu_pct.get(name, 0.0)
                if prev is not None and prev[0] == pgid:
                    dt = now_mono - prev[1]
                    d_ticks = cur_ticks - prev[2]
                    if dt > 0.1 and d_ticks >= 0:
                        raw_pct = (d_ticks / _CLK_TCK) / dt * 100.0
                        cpu_pct = max(0.0, min(raw_pct, max_host_pct))
                        self._cpu_pct[name] = cpu_pct
                        old_peak = float(st.get("peak_cpu_pct") or 0.0)
                        if cpu_pct > old_peak:
                            st["peak_cpu_pct"] = round(cpu_pct, 1)
                            if cpu_pct - old_peak >= 5.0:
                                state_dirty = True
                self._cpu_samples[name] = (pgid, now_mono, cur_ticks)

                limit_cpu = int(entry.max_cpu or DEFAULT_BOT_CPU)
                if limit_cpu > 0 and cpu_pct > limit_cpu:
                    ratio = (cpu_pct - limit_cpu) / cpu_pct
                    pause_s = min(CPU_MAX_THROTTLE_S, max(CPU_MIN_THROTTLE_S, CPU_WATCHDOG_INTERVAL * ratio))
                    to_throttle.append((name, pid, pgid, pause_s))
                else:
                    self._cpu_throttled[name] = False

        if state_dirty:
            STORE.save_state()
        if to_throttle:
            await asyncio.gather(
                *(self._throttle_group(n, p, g, s) for n, p, g, s in to_throttle),
                return_exceptions=True,
            )

    async def shutdown(self, stop_children: bool = True):
        self._shutting_down = True
        if self._watchdog:
            self._watchdog.cancel()
        for t in list(self._pending.values()):
            if not t.done():
                t.cancel()
        # Resume any throttled bot process groups before shutdown completes
        for name, b in list(STORE.bots.items()):
            st = self._st(name, False)
            if st and st.get("pid") and pid_alive(st["pid"]):
                signal_pid_or_group(st["pid"], signal.SIGCONT, st.get("pgid") or st["pid"])
        if stop_children:
            names = [s["name"] for s in self.list_status() if s["running"]]
            if names:
                await asyncio.gather(*(self.stop(n, by="shutdown", manual=None) for n in names), return_exceptions=True)
        for t in list(self._watch_tasks.values()):
            if not t.done():
                t.cancel()


PM = ProcessManager()


# =========================================================
# TELEGRAM UI HELPERS & ANIMATED LOADER
# =========================================================
def _strip_styles(kb: InlineKeyboardMarkup) -> InlineKeyboardMarkup:
    rows = []
    for row in kb.inline_keyboard:
        rows.append([InlineKeyboardButton(text=b.text, url=b.url, callback_data=b.callback_data) for b in row])
    return InlineKeyboardMarkup(rows)


def btn(
    text: str,
    data: Optional[str] = None,
    color: Optional[str] = None,
    url: Optional[str] = None,
    emoji_key: Optional[str] = None,
) -> InlineKeyboardButton:
    global _STYLE_OK
    t = str(text)[:64]
    if url is not None:
        return InlineKeyboardButton(text=t, url=url)
    extra: Dict[str, Any] = {}
    if color and _STYLE_OK is not False:
        extra["style"] = color
    if emoji_key:
        eid = CUSTOM_EMOJIS.get(emoji_key, "").strip()
        if eid:
            extra["icon_custom_emoji_id"] = eid
    if extra:
        try:
            b = InlineKeyboardButton(text=t, callback_data=data, api_kwargs=extra)
            if color:
                _STYLE_OK = True
            return b
        except Exception:
            if color:
                _STYLE_OK = False
    if color and _STYLE_OK is False:
        t = COLOR_FALLBACK.get(color, "") + t
    return InlineKeyboardButton(text=t, callback_data=data)


def KB(rows: List[List[InlineKeyboardButton]]) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(rows)


async def safe_send(bot, chat_id: int, text: str, kb: Optional[InlineKeyboardMarkup] = None, remove_kb: bool = False):
    markup = REMOVE_KB if remove_kb else kb
    try:
        return await bot.send_message(
            chat_id, text, reply_markup=markup, parse_mode=ParseMode.HTML, link_preview_options=NOPREVIEW
        )
    except BadRequest as e:
        s = str(e).lower()
        if ("style" in s or "emoji" in s) and isinstance(kb, InlineKeyboardMarkup):
            return await bot.send_message(
                chat_id, text, reply_markup=_strip_styles(kb), parse_mode=ParseMode.HTML, link_preview_options=NOPREVIEW
            )
        raise


async def safe_edit(q, text: str, kb: Optional[InlineKeyboardMarkup] = None):
    msg = q.message if hasattr(q, "message") else q
    try:
        if hasattr(q, "edit_message_text"):
            return await q.edit_message_text(text, reply_markup=kb, parse_mode=ParseMode.HTML, link_preview_options=NOPREVIEW)
        return await msg.edit_text(text, reply_markup=kb, parse_mode=ParseMode.HTML, link_preview_options=NOPREVIEW)
    except BadRequest as e:
        s = str(e).lower()
        if "not modified" in s:
            return msg
        if ("style" in s or "emoji" in s) and isinstance(kb, InlineKeyboardMarkup):
            if hasattr(q, "edit_message_text"):
                return await q.edit_message_text(text, reply_markup=_strip_styles(kb), parse_mode=ParseMode.HTML, link_preview_options=NOPREVIEW)
            return await msg.edit_text(text, reply_markup=_strip_styles(kb), parse_mode=ParseMode.HTML, link_preview_options=NOPREVIEW)
        try:
            return await safe_send(msg.get_bot(), msg.chat_id, text, kb)
        except Exception:
            return None
    except Exception:
        return None


async def safe_edit_strict(target, text: str, kb: Optional[InlineKeyboardMarkup] = None) -> bool:
    """Edit an existing message strictly in place. NEVER spawns duplicate fallback messages."""
    try:
        if hasattr(target, "edit_message_text"):
            await target.edit_message_text(text, reply_markup=kb, parse_mode=ParseMode.HTML, link_preview_options=NOPREVIEW)
        else:
            await target.edit_text(text, reply_markup=kb, parse_mode=ParseMode.HTML, link_preview_options=NOPREVIEW)
        return True
    except BadRequest as e:
        s = str(e).lower()
        if "not modified" in s:
            return True
        if ("style" in s or "emoji" in s) and isinstance(kb, InlineKeyboardMarkup):
            try:
                stripped = _strip_styles(kb)
                if hasattr(target, "edit_message_text"):
                    await target.edit_message_text(text, reply_markup=stripped, parse_mode=ParseMode.HTML, link_preview_options=NOPREVIEW)
                else:
                    await target.edit_text(text, reply_markup=stripped, parse_mode=ParseMode.HTML, link_preview_options=NOPREVIEW)
                return True
            except Exception:
                return False
        return False
    except Exception:
        return False


async def clear_legacy_kb_once(bot, chat_id: int, context: Optional[ContextTypes.DEFAULT_TYPE]):
    """Silently remove any stuck legacy ReplyKeyboardMarkup without touching the editable loader."""
    if context is not None and context.user_data.get("_kb_cleared"):
        return
    try:
        tmp = await bot.send_message(chat_id, "\u2060", reply_markup=REMOVE_KB)
        try:
            await tmp.delete()
        except Exception:
            pass
        if context is not None:
            context.user_data["_kb_cleared"] = True
    except Exception:
        pass


async def animate_load(target, title: str, frames=None, delay: float = 0.22, remove_kb: bool = False):
    """Single-message glitch-free progress loader. Never duplicates messages."""
    if frames is None:
        frames = [
            ("◔", "▰▱▱▱▱", "25%"),
            ("◑", "▰▰▰▱▱", "65%"),
            ("✦", "▰▰▰▰▰", "100%"),
        ]
    is_cb = hasattr(target, "edit_message_text")
    if is_cb:
        for i, (ic, bar, pct) in enumerate(frames):
            txt = f"{ic} <b>{esc(title)}</b>\n<code>{THIN}</code>\n<code>[{bar}] {pct}</code>"
            await safe_edit_strict(target, txt, None)
            if i < len(frames) - 1:
                await asyncio.sleep(delay)
        return target.message

    bot = target.get_bot()
    chat_id = target.effective_chat.id if isinstance(target, Update) else target.chat_id
    first_ic, first_bar, first_pct = frames[0]
    first_txt = f"{first_ic} <b>{esc(title)}</b>\n<code>{THIN}</code>\n<code>[{first_bar}] {first_pct}</code>"
    try:
        # IMPORTANT: Do NOT attach ReplyKeyboardRemove to the editable loader message!
        msg = await safe_send(bot, chat_id, first_txt, kb=None, remove_kb=False)
    except TelegramError:
        return None
    for ic, bar, pct in frames[1:]:
        await asyncio.sleep(delay)
        txt = f"{ic} <b>{esc(title)}</b>\n<code>{THIN}</code>\n<code>[{bar}] {pct}</code>"
        await safe_edit_strict(msg, txt, None)
    return msg


# =========================================================
# FORCE-JOIN GATE
# =========================================================
class JoinGate:
    def __init__(self):
        self._ok: Dict[int, float] = {}
        self.errors: Dict[str, str] = {}

    @staticmethod
    def active() -> bool:
        return bool(STORE.force_join_enabled and STORE.force_channels)

    @staticmethod
    def _chat_id(ch: dict) -> Any:
        c = str(ch.get("chat"))
        return int(c) if re.fullmatch(r"-?\d+", c) else c

    def forget(self, uid: Optional[int] = None):
        if uid is None:
            self._ok.clear()
        else:
            self._ok.pop(int(uid), None)

    async def missing(self, bot, uid: int, force: bool = False) -> List[dict]:
        if not self.active() or STORE.is_admin(uid):
            return []
        if not force and time.time() - self._ok.get(int(uid), 0) < JOIN_CACHE_TTL:
            return []
        missing: List[dict] = []
        for ch in STORE.force_channels:
            key = str(ch.get("chat"))
            try:
                m = await bot.get_chat_member(chat_id=self._chat_id(ch), user_id=int(uid))
                self.errors.pop(key, None)
                status = str(getattr(m, "status", ""))
                joined = status in ("member", "administrator", "creator", "owner") or (
                    status == "restricted" and bool(getattr(m, "is_member", False))
                )
                if not joined:
                    missing.append(ch)
            except TelegramError as e:
                self.errors[key] = str(e)
                log.warning("Force-join check failed for %s: %s", key, e)
        if not missing:
            self._ok[int(uid)] = time.time()
        else:
            self._ok.pop(int(uid), None)
        return missing


JOIN = JoinGate()


def join_prompt(missing: List[dict]) -> Tuple[str, InlineKeyboardMarkup]:
    lines = [
        f"{E('lock', '🔒')} <b>𝐉𝐎𝐈𝐍 𝐑𝐄𝐐𝐔𝐈𝐑𝐄𝐃</b>",
        f"<code>{LINE}</code>",
        "",
        "Please join the required channel(s) below to unlock Host Manager:",
        "",
    ]
    rows: List[List[InlineKeyboardButton]] = []
    for ch in missing:
        title = str(ch.get("title") or ch.get("chat"))
        lines.append(f"▸ <b>{esc(title)}</b>")
        link = str(ch.get("link") or "")
        if link.startswith(("http://", "https://", "tg://")):
            rows.append([btn(f"📢 𝗝𝗼𝗶𝗻 {title}"[:58], url=link)])
    lines += ["", "Tap <b>Verify Membership</b> once joined."]
    rows.append([btn("✅ 𝗩𝗲𝗿𝗶𝗳𝘆 𝗠𝗲𝗺𝗯𝗲𝗿𝘀𝗵𝗶𝗽", "fj:verify", "success")])
    return "\n".join(lines), KB(rows)


async def send_join_prompt(update: Update, missing: List[dict]):
    text, kb = join_prompt(missing)
    q = update.callback_query
    if q:
        await q.answer("Please join the required channel(s) first.", show_alert=True)
        await safe_send(q.message.get_bot(), q.message.chat_id, text, kb)
    elif update.effective_message:
        await safe_send(update.get_bot(), update.effective_chat.id, text, kb)


# =========================================================
# ACCESS DECORATORS & STATE
# =========================================================
def get_actor(update: Update) -> Optional[User]:
    u = update.effective_user
    if not u:
        return None
    if STORE.owner_id == 0:
        log.warning("No HOST_BOT_OWNER_ID set; first user %s becomes owner.", u.id)
        STORE.bootstrap_owner(u.id, u.username or "")
    elif STORE.is_admin(u.id):
        STORE.bootstrap_owner(u.id, u.username or "")
    return STORE.get_or_create(u.id, u.username or "")


async def _deny(update: Update, msg: str):
    q = update.callback_query
    if q:
        await q.answer(msg, show_alert=True)
    elif update.effective_message:
        await update.effective_message.reply_text(msg)


def require_user(func):
    @functools.wraps(func)
    async def wrap(update: Update, context: ContextTypes.DEFAULT_TYPE, *a, **kw):
        user = get_actor(update)
        if not user:
            return None
        if user.is_banned:
            await _deny(update, "⛔ Your account is banned.")
            return None
        if not user.is_admin and JOIN.active():
            missing = await JOIN.missing(context.bot, user.user_id)
            if missing:
                await send_join_prompt(update, missing)
                return None
        return await func(update, context, *a, **kw)
    return wrap


def require_admin(func):
    @functools.wraps(func)
    async def wrap(update: Update, context: ContextTypes.DEFAULT_TYPE, *a, **kw):
        user = get_actor(update)
        if not user or not user.is_admin:
            await _deny(update, "⛔ Admin access required.")
            return None
        return await func(update, context, *a, **kw)
    return wrap


def owned_bot(user: User, name: str) -> Optional[BotEntry]:
    entry = STORE.bots.get(name)
    if not entry or (entry.owner_id != user.user_id and not user.is_admin):
        return None
    return entry


def visible_statuses(user: User) -> List[dict]:
    return PM.list_status(owner_id=None if user.is_admin else user.user_id)


_STATUS_TASKS: Dict[int, asyncio.Task] = {}
_BACKUP_LOCKS: Dict[int, asyncio.Lock] = {}
_REDEEM_FAILS: Dict[int, List[float]] = {}


def _cancel_status_task(uid: int):
    t = _STATUS_TASKS.pop(int(uid), None)
    if t and not t.done():
        t.cancel()


def _clear_ui_state(context: ContextTypes.DEFAULT_TYPE, uid: Optional[int] = None, keep_upload: bool = False):
    for k in ("ui_state", "ui_data", "add", "pending_cmd", "bc_draft"):
        context.user_data.pop(k, None)
    if not keep_upload:
        context.user_data.pop("upload", None)
        if uid is not None:
            _cancel_status_task(uid)


def _backup_lock(uid: int) -> asyncio.Lock:
    if uid not in _BACKUP_LOCKS:
        _BACKUP_LOCKS[uid] = asyncio.Lock()
    return _BACKUP_LOCKS[uid]


# =========================================================
# UI RENDERERS — BUTTONS-ONLY DASHBOARDS
# =========================================================
def access_badge(user: User) -> str:
    if user.is_banned:
        return "🚫 Banned"
    if user.user_id == STORE.owner_id:
        return "👑 Owner"
    if user.is_admin:
        return "🛡 Admin"
    if user.has_access():
        return f"✅ Active ({fmt_remaining(user.expires_at)})"
    if user.expires_at:
        return "❌ Expired"
    return "⚪ No Plan"


def quota_block(user: User) -> str:
    q = user.quota()
    nb, alloc = STORE.usage(user.user_id)
    alloc_cpu = STORE.cpu_usage(user.user_id)
    live = PM.user_live_mb(user.user_id)
    live_cpu = PM.user_live_cpu(user.user_id)
    if q.unlimited:
        return (
            f"▸ Slots : <b>{nb}</b> (Unlimited)\n"
            f"▸ RAM   : <b>{alloc} MB</b> alloc  •  <b>{live:.0f} MB</b> live\n"
            f"▸ CPU   : <b>{alloc_cpu}%</b> alloc  •  <b>{live_cpu:.0f}%</b> live"
        )
    free = max(0, q.max_ram_mb - alloc)
    free_cpu = max(0, q.max_cpu - alloc_cpu)
    bar_ram = progress_bar(alloc, q.max_ram_mb, 8)
    bar_cpu = progress_bar(alloc_cpu, q.max_cpu, 8)
    return (
        f"▸ Slots : <b>{nb}/{q.max_bots}</b> used\n"
        f"▸ RAM   : <b>{alloc}/{q.max_ram_mb} MB</b> ({free} MB free) · <b>{live:.0f} MB</b> live\n"
        f"▸         <code>{bar_ram}</code>\n"
        f"▸ CPU   : <b>{alloc_cpu}/{q.max_cpu}%</b> ({free_cpu}% free) · <b>{live_cpu:.0f}%</b> live\n"
        f"▸         <code>{bar_cpu}</code>"
    )


def main_menu_kb(user: User) -> InlineKeyboardMarkup:
    rows = [
        [btn("📋 𝗠𝘆 𝗕𝗼𝘁𝘀", "m:list:0", "primary", emoji_key="bot"), btn("➕ 𝗔𝗱𝗱 𝗕𝗼𝘁", "m:add", "success")],
        [btn("🔑 𝗥𝗲𝗱𝗲𝗲𝗺 𝗞𝗲𝘆", "m:redeem", "primary", emoji_key="key"), btn("👤 𝗠𝘆 𝗣𝗹𝗮𝗻", "m:plan", "primary")],
        [btn("🆘 𝗦𝘂𝗽𝗽𝗼𝗿𝘁", "m:support", "primary"), btn("⚙️ 𝗠𝗼𝗿𝗲 & 𝗧𝗼𝗼𝗹𝘀", "m:tools", "primary", emoji_key="settings")],
    ]
    if user.is_admin:
        pend = len(STORE.pending_key_requests())
        pend_app = len(STORE.pending_bot_approvals())
        tot_pend = pend + pend_app
        lbl = f"🛠 𝗔𝗱𝗺𝗶𝗻 𝗣𝗮𝗻𝗲𝗹 ({tot_pend} pend)" if tot_pend else "🛠 𝗔𝗱𝗺𝗶𝗻 𝗣𝗮𝗻𝗲𝗹"
        rows.append([btn(lbl, "adm:home", "danger", emoji_key="admin")])
    return KB(rows)


def render_tools_menu(user: User) -> str:
    sts = visible_statuses(user)
    running = sum(1 for s in sts if s["running"])
    return (
        f"{E('settings', '⚙️')} <b>𝐌𝐎𝐑𝐄 & 𝐓𝐎𝐎𝐋𝐒</b>\n"
        f"<code>{LINE}</code>\n\n"
        f"<blockquote>"
        f"▸ Running : <b>{running}/{len(sts)}</b> bot(s)\n"
        f"▸ Manage files, download backups, check stats, or view the guide."
        f"</blockquote>"
    )


def tools_menu_kb() -> InlineKeyboardMarkup:
    return KB([
        [btn("📥 𝗨𝗽𝗹𝗼𝗮𝗱 𝗙𝗶𝗹𝗲𝘀", "m:pick:upload", "success", emoji_key="upload"), btn("📁 𝗕𝗿𝗼𝘄𝘀𝗲 𝗙𝗶𝗹𝗲𝘀", "m:pick:files", "primary", emoji_key="folder")],
        [btn("🗄 𝗕𝗮𝗰𝗸𝘂𝗽 𝗔𝗹𝗹", "m:mybackup", "primary", emoji_key="backup"), btn("📈 𝗦𝘆𝘀𝘁𝗲𝗺 𝗦𝘁𝗮𝘁𝘀", "m:stats", "primary", emoji_key="chart")],
        [btn("🏓 𝗣𝗶𝗻𝗴", "m:ping", "primary"), btn("📘 𝗚𝘂𝗶𝗱𝗲", "m:help", "primary")],
        [btn("🔄 𝗥𝗲𝗳𝗿𝗲𝘀𝗵", "m:tools", "primary"), btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")],
    ])


def back_menu_kb(extra_back: Optional[Tuple[str, str]] = None) -> InlineKeyboardMarkup:
    rows = []
    if extra_back:
        rows.append([btn(extra_back[0], extra_back[1], "primary"), btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")])
    else:
        rows.append([btn("📋 𝗠𝘆 𝗕𝗼𝘁𝘀", "m:list:0", "primary"), btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")])
    return KB(rows)


def render_menu(user: User) -> str:
    sts = visible_statuses(user)
    running = sum(1 for s in sts if s["running"])
    return (
        f"{E('sparkle', '✦')} <b>𝐇𝐎𝐒𝐓 𝐌𝐀𝐍𝐀𝐆𝐄𝐑 𝐕𝟒</b> {E('sparkle', '✦')}\n"
        f"<code>{LINE}</code>\n\n"
        f"<blockquote>"
        f"▸ Account : <code>{user.user_id}</code> ({access_badge(user)})\n"
        f"▸ Bots    : <b>{running}/{len(sts)}</b> running\n"
        f"{quota_block(user)}"
        f"</blockquote>\n"
        f"<i>Tap a button below or send a .py / .zip file anytime.</i>"
    )


def render_plan(user: User) -> str:
    q = user.quota()
    lines = [
        f"{E('crown', '👤')} <b>𝐌𝐘 𝐏𝐋𝐀𝐍 & 𝐐𝐔𝐎𝐓𝐀</b>",
        f"<code>{LINE}</code>",
        "",
        "<blockquote>",
        f"▸ User ID : <code>{user.user_id}</code>",
        f"▸ Status  : <b>{access_badge(user)}</b>",
        f"▸ Plan    : <b>{esc(user.plan_name)}</b>",
    ]
    if not user.is_admin:
        lines.append(f"▸ Expires : <b>{fmt_ts(user.expires_at)}</b>")
    lines.append(quota_block(user))
    lines.append("</blockquote>")

    mine = PM.list_status(owner_id=user.user_id)
    if mine:
        lines += ["", "<b>Per-Bot Allocation (RAM / CPU):</b>"]
        for s in mine:
            live_ram = f" ({s['mem_kb']/1024:.0f} MB" if s.get("mem_kb") else ""
            if s["running"]:
                live_str = f" ({s['mem_kb']/1024:.0f} MB · {s['cpu_pct']:.0f}% live)" if live_ram else f" ({s['cpu_pct']:.0f}% live)"
            else:
                live_str = ""
            ap = s.get("approval_status", "approved")
            ic = "🟢" if s["running"] else ("⏳" if ap == "pending" else ("⛔" if ap == "rejected" else "🔴"))
            ap_tag = " [pending]" if ap == "pending" else (" [rejected]" if ap == "rejected" else "")
            lines.append(
                f"{ic} <code>{esc(s['name'])}</code> — "
                f"<b>{s['max_ram_mb']} MB</b> · <b>{s['max_cpu']}%</b>{live_str}{ap_tag}"
            )
    if not q.unlimited and not user.has_access():
        lines += ["", "💡 <i>Tap <b>Redeem Key</b> to activate or request a key.</i>"]
    return "\n".join(lines)


def plan_kb(user: User) -> InlineKeyboardMarkup:
    rows = []
    if not user.is_admin:
        row = [btn("🔑 𝗥𝗲𝗱𝗲𝗲𝗺 𝗞𝗲𝘆", "m:redeem", "success")]
        if STORE.key_requests_enabled:
            row.append(btn("📩 𝗥𝗲𝗾𝘂𝗲𝘀𝘁 𝗞𝗲𝘆", "m:reqkey", "primary"))
        rows.append(row)
    rows.append([btn("🆘 𝗦𝘂𝗽𝗽𝗼𝗿𝘁", "m:support", "primary"), btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")])
    return KB(rows)


def render_redeem(user: User) -> str:
    tip = (
        "\n<i>Need a key? Tap <b>Request a Key</b> below.</i>"
        if STORE.key_requests_enabled and not user.is_admin
        else ""
    )
    return (
        f"{E('key', '🔑')} <b>𝐑𝐄𝐃𝐄𝐄𝐌 𝐊𝐄𝐘</b>\n"
        f"<code>{THIN}</code>\n\n"
        f"Send your plan key (<code>HVN-XXXX-XXXX-XXXX</code>) in chat.{tip}"
    )


def redeem_kb(user: User) -> InlineKeyboardMarkup:
    rows: List[List[InlineKeyboardButton]] = []
    if STORE.key_requests_enabled and not user.is_admin:
        rows.append([btn("📩 𝗥𝗲𝗾𝘂𝗲𝘀𝘁 𝗮 𝗞𝗲𝘆", "m:reqkey", "success")])
    if STORE.request_contact_url:
        rows.append([btn("💬 𝗖𝗼𝗻𝘁𝗮𝗰𝘁 𝗔𝗱𝗺𝗶𝗻", url=STORE.request_contact_url)])
    rows.append([btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")])
    return KB(rows)


def render_support() -> str:
    if STORE.support_url:
        msg = "Tap the button below to message support directly on Telegram."
    elif STORE.owner_id:
        msg = "Tap the button below to open a direct chat with the admin on Telegram."
    else:
        msg = "Direct support contact has not been configured yet."
    return (
        f"🆘 <b>𝐒𝐔𝐏𝐏𝐎𝐑𝐓</b>\n"
        f"<code>{LINE}</code>\n\n"
        f"<blockquote>{msg}</blockquote>"
    )


def support_kb() -> InlineKeyboardMarkup:
    rows: List[List[InlineKeyboardButton]] = []
    if STORE.support_url:
        rows.append([btn("💬 𝗢𝗽𝗲𝗻 𝗦𝘂𝗽𝗽𝗼𝗿𝘁", url=STORE.support_url)])
    elif STORE.owner_id:
        rows.append([btn("💬 𝗠𝗲𝘀𝘀𝗮𝗴𝗲 𝗔𝗱𝗺𝗶𝗻", url=f"tg://user?id={STORE.owner_id}")])
    rows.append([btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")])
    return KB(rows)


def render_bots(sts: List[dict], page: int, title: str = "𝐌𝐘 𝐁𝐎𝐓𝐒", show_owner: bool = False) -> Tuple[str, int, int]:
    if not sts:
        return (
            f"{E('bot', '🤖')} <b>{title}</b>\n<code>{LINE}</code>\n\n"
            f"No bots hosted yet.\nTap <b>Add Bot</b> or drop a <code>.py</code> / <code>.zip</code> file directly!"
        ), 0, 1
    per = 5
    tp = max(1, (len(sts) + per - 1) // per)
    page = max(0, min(page, tp - 1))
    items = sts[page * per:(page + 1) * per]
    lines = [f"{E('bot', '🤖')} <b>{title}</b>  •  Page {page + 1}/{tp}", f"<code>{LINE}</code>", ""]
    for s in items:
        own = f" · <code>{s['owner_id']}</code>" if show_owner else ""
        if s["running"]:
            live = f"{s['mem_kb']/1024:.0f}" if s.get("mem_kb") else "?"
            throt = " ⚡" if s.get("cpu_throttled") else ""
            lines.append(
                f"🟢 <b>{esc(s['name'])}</b>{own}{throt}\n"
                f"   <code>PID {s['pid']} · {fmt_duration(s['uptime'])} · {live}/{s['max_ram_mb']} MB · {s['cpu_pct']:.0f}/{s['max_cpu']}%</code>"
            )
        else:
            ap = s.get("approval_status", "approved")
            ic = "⏳" if ap == "pending" else ("⛔" if ap == "rejected" else "🔴")
            st_lbl = "pending approval" if ap == "pending" else ("rejected" if ap == "rejected" else "stopped")
            err = f"\n   <i>{esc(str(s['last_error'])[:60])}</i>" if s.get("last_error") else ""
            lines.append(f"{ic} <b>{esc(s['name'])}</b>{own}\n   <code>{st_lbl} · {s['max_ram_mb']} MB · {s['max_cpu']}%</code>{err}")
    return "\n".join(lines), page, tp


def bots_kb(sts: List[dict], page: int, tp: int, origin: str = "m:list", admin_view: bool = False) -> InlineKeyboardMarkup:
    per = 5
    page = max(0, min(page, tp - 1))
    items = sts[page * per:(page + 1) * per]
    rows: List[List[InlineKeyboardButton]] = []
    for s in items:
        n = s["name"]
        ap = s.get("approval_status", "approved")
        icon = "🟢" if s["running"] else ("⏳" if ap == "pending" else ("⛔" if ap == "rejected" else "🔴"))
        rows.append([btn(f"{icon} {n}", f"b:info:{n}")])
        rows.append([
            btn("▶️", f"b:start:{n}", "success"),
            btn("⏹", f"b:stop:{n}", "danger"),
            btn("🔁", f"b:restart:{n}", "primary"),
            btn("📜", f"b:logs:{n}", "primary"),
            btn("📁", f"f:ls:{n}:0", "primary"),
            btn("🗑", f"b:del:{n}", "danger"),
        ])
    nav = []
    if page > 0:
        nav.append(btn("⬅️ 𝗣𝗿𝗲𝘃", f"{origin}:{page - 1}", "primary"))
    if page < tp - 1:
        nav.append(btn("𝗡𝗲𝘅𝘁 ➡️", f"{origin}:{page + 1}", "primary"))
    if nav:
        rows.append(nav)
    if admin_view:
        rows.append([btn("⏹ 𝗦𝘁𝗼𝗽 𝗔𝗹𝗹", "adm:stopall", "danger"), btn("🧹 𝗖𝗹𝗲𝗮𝗿 𝗟𝗼𝗴𝘀", "adm:clearlogs", "danger")])
        rows.append([btn("🔄 𝗥𝗲𝗳𝗿𝗲𝘀𝗵", f"{origin}:{page}", "primary"), btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")])
    else:
        rows.append([btn("➕ 𝗔𝗱𝗱 𝗕𝗼𝘁", "m:add", "success"), btn("🔄 𝗥𝗲𝗳𝗿𝗲𝘀𝗵", f"{origin}:{page}", "primary")])
        rows.append([btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")])
    return KB(rows)


def render_info(s: dict, note: Optional[str] = None) -> str:
    name = s["name"]
    live = s["mem_kb"] / 1024 if s.get("mem_kb") else 0.0
    bar = progress_bar(live, max(1, s["max_ram_mb"]), 10) if s["running"] and s.get("mem_kb") else "▱" * 10 + " —"
    cpu_live = float(s.get("cpu_pct") or 0.0)
    max_cpu = int(s.get("max_cpu") or DEFAULT_BOT_CPU)
    cpu_bar = progress_bar(cpu_live, max(1, max_cpu), 10) if s["running"] else "▱" * 10 + " —"
    throt_tag = "  ⚡ <i>Throttled</i>" if s.get("cpu_throttled") else ""
    ap = s.get("approval_status", "approved")
    ap_line = (
        "⏳ <b>Pending Admin Approval</b>" if ap == "pending"
        else ("⛔ <b>Rejected by Admin</b>" if ap == "rejected" else "✅ <b>Approved</b>")
    )
    lines = [
        f"{E('bot', '🤖')} <b>{esc(name.upper())}</b>",
        f"<code>{LINE}</code>",
        "",
        "<blockquote>",
        f"▸ Status  : {'🟢 <b>Running</b>' if s['running'] else '🔴 <b>Stopped</b>'}",
        f"▸ Approval: {ap_line}",
        f"▸ Owner   : <code>{s['owner_id']}</code>",
    ]
    if s["running"]:
        lines.append(f"▸ PID     : <code>{s['pid']}</code>  •  Up: <b>{fmt_duration(s['uptime'])}</b>")
    lines += [
        f"▸ RAM     : <b>{live:.1f} / {s['max_ram_mb']} MB</b>",
        f"▸ Usage   : <code>{bar}</code>",
        f"▸ Peak    : <b>{s['peak_mem_kb']/1024:.1f} MB</b>",
        f"▸ CPU     : <b>{cpu_live:.0f}% / {max_cpu}%</b>{throt_tag}",
        f"▸ Load    : <code>{cpu_bar}</code>",
        f"▸ Peak CPU: <b>{float(s.get('peak_cpu_pct') or 0.0):.1f}%</b>",
        f"▸ Auto    : <b>{'ON ✅' if s['auto_restart'] else 'OFF ❌'}</b>  •  Restarts: <b>{s['restarts']}</b>",
        f"▸ Command : <code>{esc(s['command_str'])}</code>",
        "</blockquote>",
    ]
    if s.get("last_error"):
        lines.append(f"\n⚠️ <b>Last Error:</b> <code>{esc(str(s['last_error'])[:180])}</code>")
    if note:
        lines.append(f"\n{esc(note)}")
    return "\n".join(lines)


def info_kb(s: dict, viewer: Optional[User] = None) -> InlineKeyboardMarkup:
    n = s["name"]
    rows: List[List[InlineKeyboardButton]] = [
        [
            btn("▶️ 𝗦𝘁𝗮𝗿𝘁", f"i:start:{n}", "success"),
            btn("⏹ 𝗦𝘁𝗼𝗽", f"i:stop:{n}", "danger"),
            btn("🔁 𝗥𝗲𝘀𝘁𝗮𝗿𝘁", f"i:restart:{n}", "primary"),
        ],
        [
            btn("📜 𝗟𝗼𝗴𝘀", f"b:logs:{n}", "primary"),
            btn("📁 𝗙𝗶𝗹𝗲𝘀", f"f:ls:{n}:0", "primary"),
            btn("📥 𝗨𝗽𝗹𝗼𝗮𝗱", f"f:up:{n}", "success"),
        ],
        [
            btn("🧠 𝗦𝗲𝘁 𝗥𝗔𝗠", f"i:ram:{n}", "primary"),
            btn("⚡ 𝗦𝗲𝘁 𝗖𝗣𝗨", f"i:cpu:{n}", "primary"),
            btn("⚙️ 𝗦𝗲𝘁 𝗖𝗺𝗱", f"i:cmd:{n}", "primary"),
        ],
        [
            btn(f"🔁 𝗔𝘂𝘁𝗼: {'𝗢𝗡' if s['auto_restart'] else '𝗢𝗙𝗙'}", f"i:auto:{n}", "success" if s["auto_restart"] else "danger"),
            btn("🧹 𝗖𝗹𝗲𝗮𝗿 𝗟𝗼𝗴𝘀", f"i:clearlog:{n}", "danger"),
            btn("🗑 𝗗𝗲𝗹𝗲𝘁𝗲", f"b:del:{n}", "danger"),
        ],
    ]
    if viewer and viewer.is_admin and s.get("approval_status") in ("pending", "rejected"):
        req = STORE.get_pending_approval_for_bot(n)
        if req:
            aid = req["id"]
            rows.append([
                btn("✅ 𝗔𝗽𝗽𝗿𝗼𝘃𝗲 & 𝗦𝘁𝗮𝗿𝘁", f"adm:apact:{aid}:as", "success"),
                btn("⛔ 𝗥𝗲𝗷𝗲𝗰𝘁", f"adm:apact:{aid}:no", "danger"),
            ])
        elif s.get("approval_status") == "rejected":
            entry = STORE.bots.get(n)
            if entry:
                rows.append([btn("✅ 𝗔𝗽𝗽𝗿𝗼𝘃𝗲 𝗕𝗼𝘁", f"adm:apbot:{n}:as", "success")])
    rows.append([btn("📋 𝗕𝗼𝘁𝘀", "m:list:0", "primary"), btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")])
    return KB(rows)


def bot_picker_kb(user: User, prefix: str) -> Tuple[str, InlineKeyboardMarkup]:
    sts = visible_statuses(user)[:30]
    if not sts:
        return "You have no bots yet. Tap <b>Add Bot</b> or drop a <code>.py</code> / <code>.zip</code> file!", back_menu_kb()
    rows: List[List[InlineKeyboardButton]] = []
    row: List[InlineKeyboardButton] = []
    for s in sts:
        cb = f"{prefix}:{s['name']}" + (":0" if prefix == "f:ls" else "")
        row.append(btn(f"{'🟢' if s['running'] else '🔴'} {s['name']}", cb, "primary"))
        if len(row) == 2:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    rows.append([btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")])
    return f"{E('folder', '📁')} <b>SELECT A BOT</b>\n<code>{THIN}</code>", KB(rows)


# =========================================================
# ADMIN PANEL RENDERERS
# =========================================================
def render_admin_home() -> str:
    users = list(STORE.users.values())
    active_u = sum(1 for u in users if u.has_access() and not u.is_admin)
    banned_u = sum(1 for u in users if u.is_banned)
    unused_k = sum(1 for k in STORE.keys.values() if not k.get("revoked") and not k.get("used_by"))
    sts = PM.list_status(owner_id=None)
    running = sum(1 for s in sts if s["running"])
    mem = read_meminfo()
    ram_line = "—"
    ram_bar = ""
    if "MemTotal" in mem and "MemAvailable" in mem:
        tot, av = mem["MemTotal"], mem["MemAvailable"]
        used = max(0, tot - av)
        ram_line = f"{used/1024:.0f}/{tot/1024:.0f} MB"
        ram_bar = f"\n▸ Usage  : <code>{progress_bar(used, tot, 10)}</code>"

    pend = len(STORE.pending_key_requests())
    pend_app = len(STORE.pending_bot_approvals())
    pbbk_cnt = len(list_per_bot_backups())
    sup_status = "Custom Link ✅" if STORE.support_url else ("Owner ID ✅" if STORE.owner_id else "Not Set")
    cores = host_cpu_count()
    live_cpu = PM.total_live_cpu()
    return (
        f"{E('crown', '👑')} <b>𝐀𝐃𝐌𝐈𝐍 𝐏𝐀𝐍𝐄𝐋</b> {E('sparkle', '✦')}\n"
        f"<code>{LINE}</code>\n\n"
        f"<blockquote>"
        f"▸ Users      : <b>{len(users)}</b> ({active_u} active • {banned_u} banned)\n"
        f"▸ Bots       : <b>{running}/{len(sts)}</b> running\n"
        f"▸ Approvals  : <b>{pend_app}</b> pending bot(s)\n"
        f"▸ Per-Bot Bk : <b>{pbbk_cnt}</b> archive(s) preserved\n"
        f"▸ Keys Ready : <b>{unused_k}</b> unused ({pend} pending req)\n"
        f"▸ Support    : <b>{sup_status}</b>\n"
        f"▸ Host CPU   : <b>{live_cpu:.0f}%</b> ({cores} core{'s' if cores != 1 else ''})\n"
        f"▸ Server RAM : <b>{ram_line}</b>{ram_bar}"
        f"</blockquote>\n"
        f"<i>Use <b>Settings</b> for Support, Force Join, Backups & Server tools.</i>"
    )


def admin_home_kb(user: User) -> InlineKeyboardMarkup:
    pend = len(STORE.pending_key_requests())
    pend_app = len(STORE.pending_bot_approvals())
    req_lbl = f"📩 𝗞𝗲𝘆 𝗥𝗲𝗾𝘀 ({pend})" if pend else "📩 𝗞𝗲𝘆 𝗥𝗲𝗾𝘀"
    app_lbl = f"🛡 𝗕𝗼𝘁 𝗔𝗽𝗽𝗿𝗼𝘃𝗮𝗹𝘀 ({pend_app})" if pend_app else "🛡 𝗕𝗼𝘁 𝗔𝗽𝗽𝗿𝗼𝘃𝗮𝗹𝘀"
    rows = [
        [btn("👥 𝗨𝘀𝗲𝗿𝘀", "adm:users:0", "primary", emoji_key="users"), btn("🔑 𝗞𝗲𝘆𝘀 𝗦𝘁𝘂𝗱𝗶𝗼", "adm:keys:unused:0", "success", emoji_key="key")],
        [btn(app_lbl, "adm:approvals:0", "success" if pend_app else "primary"), btn(req_lbl, "adm:reqs", "success" if pend else "primary")],
        [btn("🤖 𝗔𝗹𝗹 𝗕𝗼𝘁𝘀", "adm:allbots:0", "primary", emoji_key="bot"), btn("🗄 𝗣𝗲𝗿-𝗕𝗼𝘁 𝗕𝗮𝗰𝗸𝘂𝗽𝘀", "adm:pbbk:0", "primary", emoji_key="backup")],
        [btn("📢 𝗕𝗿𝗼𝗮𝗱𝗰𝗮𝘀𝘁", "adm:bc", "danger", emoji_key="bell"), btn("⚙️ 𝗦𝗲𝘁𝘁𝗶𝗻𝗴𝘀", "adm:settings", "primary", emoji_key="settings")],
    ]
    if user.user_id == STORE.owner_id:
        rows.append([btn("🖥 𝗢𝘄𝗻𝗲𝗿 𝗦𝗵𝗲𝗹𝗹", "adm:cmd", "danger", emoji_key="terminal")])
    rows.append([btn("🏠 𝗨𝘀𝗲𝗿 𝗠𝗲𝗻𝘂", "m:menu", "primary")])
    return KB(rows)


def render_admin_bot_approvals(page: int = 0) -> Tuple[str, InlineKeyboardMarkup]:
    reqs = STORE.pending_bot_approvals()
    per = 5
    tp = max(1, (len(reqs) + per - 1) // per)
    page = max(0, min(page, tp - 1))
    chunk = reqs[page * per:(page + 1) * per]
    lines = [
        f"🛡 <b>𝐁𝐎𝐓 𝐀𝐏𝐏𝐑𝐎𝐕𝐀𝐋𝐒 ({len(reqs)})</b>  •  Page {page + 1}/{tp}",
        f"<code>{LINE}</code>",
        "",
    ]
    rows: List[List[InlineKeyboardButton]] = []
    if not chunk:
        lines.append("<i>No bots waiting for approval right now.</i>")
    for r in chunk:
        aid = r["id"]
        bname = r["bot_name"]
        uid = r["owner_id"]
        handle = f"@{esc(r['username'])}" if r.get("username") else f"<code>{uid}</code>"
        entry = STORE.bots.get(bname)
        cmd_s = esc(shlex.join(entry.command)) if entry else "?"
        src = esc(str(r.get("source") or "upload"))
        lines.append(
            f"▸ <b>#{aid}</b> • <code>{esc(bname)}</code> ({src})\n"
            f"   Owner: {handle} (<code>{uid}</code>)\n"
            f"   Cmd: <code>{cmd_s[:64]}</code>"
        )
        rows.append([
            btn(f"📁 {bname}", f"f:ls:{bname}:0", "primary"),
            btn("✅ Start", f"adm:apact:{aid}:as", "success"),
            btn("✔️", f"adm:apact:{aid}:ok", "success"),
            btn("⛔", f"adm:apact:{aid}:no", "danger"),
        ])
    nav: List[InlineKeyboardButton] = []
    if page > 0:
        nav.append(btn("⬅️ 𝗣𝗿𝗲𝘃", f"adm:approvals:{page - 1}", "primary"))
    if page < tp - 1:
        nav.append(btn("𝗡𝗲𝘅𝘁 ➡️", f"adm:approvals:{page + 1}", "primary"))
    if nav:
        rows.append(nav)
    rows.append([btn("🔄 𝗥𝗲𝗳𝗿𝗲𝘀𝗵", f"adm:approvals:{page}", "primary"), btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")])
    return "\n".join(lines), KB(rows)


def render_per_bot_backups(page: int = 0) -> Tuple[str, InlineKeyboardMarkup]:
    items = list_per_bot_backups()
    per = 6
    tp = max(1, (len(items) + per - 1) // per)
    page = max(0, min(page, tp - 1))
    chunk = items[page * per:(page + 1) * per]
    total_bytes = sum(x["size"] for x in items)
    lines = [
        f"🗄 <b>𝐏𝐄𝐑-𝐁𝐎𝐓 𝐁𝐀𝐂𝐊𝐔𝐏𝐒 ({len(items)})</b>  •  Page {page + 1}/{tp}",
        f"<code>{LINE}</code>",
        f"▸ Storage : <b>{fmt_bytes(total_bytes)}</b>  •  Path: <code>per_bot/</code>",
        "<i>Preserved even when users delete a bot + its files.</i>",
        "",
    ]
    rows: List[List[InlineKeyboardButton]] = []
    if not chunk:
        lines.append("<i>No per-bot backups saved yet.</i>")
    for idx, it in enumerate(chunk, start=page * per + 1):
        status_ic = "🟢" if it["active"] else "🪦"
        st_txt = "active" if it["active"] else "deleted"
        lines.append(
            f"<b>{idx}.</b> {status_ic} <code>{esc(it['bot_name'])}</code> "
            f"(<code>{it['owner_id']}</code> · {st_txt})\n"
            f"   <code>{fmt_bytes(it['size'])} · {fmt_ts(it['mtime'])}</code>"
        )
        bid = it["id"]
        rows.append([
            btn(f"{idx}. {it['bot_name'][:14]}", f"adm:pbv:{bid}:{page}", "primary"),
            btn("⬇️", f"adm:pbdl:{bid}:{page}", "success"),
            btn("🗑", f"adm:pbdel:{bid}:{page}", "danger"),
        ])
    nav: List[InlineKeyboardButton] = []
    if page > 0:
        nav.append(btn("⬅️ 𝗣𝗿𝗲𝘃", f"adm:pbbk:{page - 1}", "primary"))
    if page < tp - 1:
        nav.append(btn("𝗡𝗲𝘅𝘁 ➡️", f"adm:pbbk:{page + 1}", "primary"))
    if nav:
        rows.append(nav)
    rows.append([btn("🔄 𝗥𝗲𝗳𝗿𝗲𝘀𝗵", f"adm:pbbk:{page}", "primary"), btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")])
    return "\n".join(lines), KB(rows)


def render_per_bot_backup_detail(it: dict, page: int = 0) -> Tuple[str, InlineKeyboardMarkup]:
    bid = it["id"]
    st_txt = "🟢 Active bot" if it["active"] else "🪦 Deleted / removed bot"
    txt = (
        f"🗄 <b>𝐁𝐀𝐂𝐊𝐔𝐏 𝐃𝐄𝐓𝐀𝐈𝐋</b>\n<code>{LINE}</code>\n\n"
        f"<blockquote>"
        f"▸ Bot     : <code>{esc(it['bot_name'])}</code>\n"
        f"▸ Owner   : <code>{it['owner_id']}</code>\n"
        f"▸ Status  : {st_txt}\n"
        f"▸ File    : <code>{esc(it['filename'])}</code>\n"
        f"▸ Size    : <b>{fmt_bytes(it['size'])}</b>\n"
        f"▸ Created : <i>{fmt_ts(it['mtime'])}</i>"
        f"</blockquote>"
    )
    kb = KB([
        [btn("⬇️ 𝗗𝗼𝘄𝗻𝗹𝗼𝗮𝗱", f"adm:pbdl:{bid}:{page}", "success"), btn("🗑 𝗗𝗲𝗹𝗲𝘁𝗲", f"adm:pbdel:{bid}:{page}", "danger")],
        [btn("⬅️ 𝗣𝗲𝗿-𝗕𝗼𝘁 𝗕𝗮𝗰𝗸𝘂𝗽𝘀", f"adm:pbbk:{page}", "primary")],
    ])
    return txt, kb


def render_admin_requests() -> Tuple[str, InlineKeyboardMarkup]:
    reqs = STORE.pending_key_requests()
    lines = [
        f"📩 <b>𝐊𝐄𝐘 𝐑𝐄𝐐𝐔𝐄𝐒𝐓𝐒 ({len(reqs)})</b>",
        f"<code>{LINE}</code>",
        "",
    ]
    rows: List[List[InlineKeyboardButton]] = []
    if not reqs:
        lines.append("<i>No pending key requests right now.</i>")
    for r in reqs[:6]:
        rid = r["id"]
        uid = r["user_id"]
        handle = f"@{esc(r['username'])}" if r.get("username") else f"<code>{uid}</code>"
        note = f"\n   ▸ <i>{esc(r['note'])}</i>" if r.get("note") else ""
        lines.append(f"▸ <b>#{rid}</b> • {handle} (<code>{uid}</code>){note}")
        rows.append([
            btn(f"🎁 7d #{rid[:4]}", f"adm:reqact:{rid}:g7", "success"),
            btn("🎁 30d", f"adm:reqact:{rid}:g30", "success"),
            btn("🔑 Key", f"adm:reqact:{rid}:key", "primary"),
            btn("✖️", f"adm:reqact:{rid}:no", "danger"),
        ])
    rows.append([btn("🆘 𝗦𝘂𝗽𝗽𝗼𝗿𝘁 & 𝗥𝗲𝗾 𝗦𝗲𝘁𝘁𝗶𝗻𝗴𝘀", "adm:supportcfg", "primary")])
    rows.append([btn("🔄 𝗥𝗲𝗳𝗿𝗲𝘀𝗵", "adm:reqs", "primary"), btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")])
    return "\n".join(lines), KB(rows)


def render_support_settings() -> Tuple[str, InlineKeyboardMarkup]:
    sup = esc(STORE.support_url) if STORE.support_url else "<i>Not set (direct Owner ID button)</i>"
    rlink = esc(STORE.request_contact_url) if STORE.request_contact_url else "<i>Not set</i>"
    txt = (
        f"🆘 <b>𝐒𝐔𝐏𝐏𝐎𝐑𝐓 & 𝐊𝐄𝐘 𝐑𝐄𝐐𝐔𝐄𝐒𝐓 𝐒𝐄𝐓𝐓𝐈𝐍𝐆𝐒</b>\n"
        f"<code>{LINE}</code>\n\n"
        f"<blockquote>"
        f"▸ Key Requests : <b>{'ON ✅' if STORE.key_requests_enabled else 'OFF ❌'}</b>\n"
        f"▸ Support Link : {sup}\n"
        f"▸ Req Contact  : {rlink}"
        f"</blockquote>\n"
        f"<i>Users contact support via direct button only (custom link or Owner ID).</i>"
    )
    kb = KB([
        [btn(f"📩 𝗞𝗲𝘆 𝗥𝗲𝗾𝘂𝗲𝘀𝘁𝘀: {'𝗢𝗡 ✅' if STORE.key_requests_enabled else '𝗢𝗙𝗙 ❌'}", "adm:reqtog", "success" if STORE.key_requests_enabled else "danger")],
        [btn("🆘 𝗦𝗲𝘁 𝗦𝘂𝗽𝗽𝗼𝗿𝘁 𝗟𝗶𝗻𝗸", "adm:setsup", "primary"), btn("🗑 𝗖𝗹𝗲𝗮𝗿", "adm:clrsup", "danger")],
        [btn("💬 𝗦𝗲𝘁 𝗥𝗲𝗾 𝗖𝗼𝗻𝘁𝗮𝗰𝘁", "adm:setreqlink", "primary"), btn("🗑 𝗖𝗹𝗲𝗮𝗿", "adm:clrreqlink", "danger")],
        [btn("📩 𝗩𝗶𝗲𝘄 𝗥𝗲𝗾𝘂𝗲𝘀𝘁𝘀", "adm:reqs", "primary"), btn("⬅️ 𝗦𝗲𝘁𝘁𝗶𝗻𝗴𝘀", "adm:settings", "primary")],
    ])
    return txt, kb


def render_user_detail(u: User) -> str:
    nb, alloc = STORE.usage(u.user_id)
    alloc_cpu = STORE.cpu_usage(u.user_id)
    q = u.quota()
    lim = "Unlimited" if q.unlimited else f"{nb}/{q.max_bots} bots · {alloc}/{q.max_ram_mb} MB · {alloc_cpu}/{q.max_cpu}% CPU"
    exp = "Never" if u.is_admin else fmt_ts(u.expires_at)
    return (
        f"{E('users', '👤')} <b>𝐔𝐒𝐄𝐑 <code>{u.user_id}</code></b>\n"
        f"<code>{LINE}</code>\n\n"
        f"<blockquote>"
        f"▸ Handle  : @{esc(u.username or '—')}\n"
        f"▸ Status  : <b>{access_badge(u)}</b>\n"
        f"▸ Plan    : <b>{esc(u.plan_name)}</b>\n"
        f"▸ Quota   : <b>{lim}</b>\n"
        f"▸ Expires : <b>{exp}</b>\n"
        f"▸ Joined  : <i>{fmt_ts(u.created_at)}</i>"
        f"</blockquote>"
    )


def user_detail_kb(actor: User, target: User) -> InlineKeyboardMarkup:
    uid = target.user_id
    rows: List[List[InlineKeyboardButton]] = []
    if not target.is_admin:
        rows.append([btn("🎁 𝗚𝗿𝗮𝗻𝘁 / 𝗘𝘅𝘁𝗲𝗻𝗱 𝗣𝗹𝗮𝗻", f"adm:ugrant:{uid}", "success"), btn("📊 𝗘𝗱𝗶𝘁 𝗤𝘂𝗼𝘁𝗮", f"adm:uquota:{uid}", "primary")])
        rows.append([
            btn("❌ 𝗥𝗲𝘃𝗼𝗸𝗲 𝗣𝗹𝗮𝗻", f"adm:urevoke:{uid}", "danger"),
            btn("✅ 𝗨𝗻𝗯𝗮𝗻" if target.is_banned else "🚫 𝗕𝗮𝗻", f"adm:uban:{uid}", "success" if target.is_banned else "danger"),
        ])
    rows.append([btn("🤖 𝗩𝗶𝗲𝘄 𝗕𝗼𝘁𝘀", f"adm:ubots:{uid}", "primary"), btn("⏹ 𝗦𝘁𝗼𝗽 𝗔𝗹𝗹 𝗕𝗼𝘁𝘀", f"adm:ustop:{uid}", "danger")])
    if uid != STORE.owner_id:
        if target.is_admin and actor.user_id == STORE.owner_id:
            rows.append([btn("👤 𝗥𝗲𝗺𝗼𝘃𝗲 𝗔𝗱𝗺𝗶𝗻", f"adm:uadmtog:{uid}", "danger")])
        elif not target.is_admin:
            rows.append([btn("👑 𝗠𝗮𝗸𝗲 𝗔𝗱𝗺𝗶𝗻", f"adm:uadmtog:{uid}", "primary")])
    rows.append([btn("⬅️ 𝗨𝘀𝗲𝗿𝘀", "adm:users:0", "primary"), btn("🛠 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")])
    return KB(rows)


def render_channels_admin() -> Tuple[str, InlineKeyboardMarkup]:
    lines = [
        f"{E('lock', '🔒')} <b>𝐅𝐎𝐑𝐂𝐄 𝐉𝐎𝐈𝐍 𝐌𝐀𝐍𝐀𝐆𝐄𝐑</b>",
        f"<code>{LINE}</code>",
        "",
        f"Status: <b>{'ON ✅' if STORE.force_join_enabled else 'OFF ❌'}</b>  •  Admins are always exempt.",
        "",
    ]
    rows: List[List[InlineKeyboardButton]] = [
        [btn(f"🔒 𝗙𝗼𝗿𝗰𝗲 𝗝𝗼𝗶𝗻: {'𝗢𝗡 ✅' if STORE.force_join_enabled else '𝗢𝗙𝗙 ❌'}", "adm:fjtog", "success" if STORE.force_join_enabled else "danger")]
    ]
    if not STORE.force_channels:
        lines.append("<i>No channels configured yet. Tap <b>Add Channel</b> below.</i>")
    for idx, ch in enumerate(STORE.force_channels):
        err = JOIN.errors.get(str(ch.get("chat")))
        flag = f"\n   ⚠️ <i>{esc(err[:90])}</i>" if err else ""
        lines.append(f"▸ <b>{esc(ch.get('title') or ch['chat'])}</b> (<code>{esc(ch['chat'])}</code>){flag}")
        rows.append([btn(f"🗑 𝗥𝗲𝗺𝗼𝘃𝗲 {str(ch.get('title') or ch['chat'])[:28]}", f"adm:fjdel:{idx}", "danger")])
    rows.append([btn("➕ 𝗔𝗱𝗱 𝗖𝗵𝗮𝗻𝗻𝗲𝗹", "adm:fjadd", "success")])
    rows.append([btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")])
    return "\n".join(lines), KB(rows)


# =========================================================
# FILE MANAGER & BACKUP UI
# =========================================================
def render_files(entry: BotEntry, files: List[dict], page: int, total_bytes: int) -> Tuple[str, int, int]:
    tp = max(1, (len(files) + FILES_PER_PAGE - 1) // FILES_PER_PAGE)
    page = max(0, min(page, tp - 1))
    chunk = files[page * FILES_PER_PAGE:(page + 1) * FILES_PER_PAGE]
    lines = [
        f"{E('folder', '📁')} <b>𝐅𝐈𝐋𝐄𝐒 • {esc(entry.name)}</b> ({page + 1}/{tp})",
        f"<code>{LINE}</code>",
        f"▸ Files   : <b>{len(files)}</b>  •  Size: <b>{fmt_bytes(total_bytes)} / {fmt_bytes(MAX_BOT_DIR_BYTES)}</b>",
        f"▸ Command : <code>{esc(shlex.join(entry.command))}</code>",
        "",
    ]
    if not files:
        lines.append("<i>Folder is empty. Tap Upload and drop your files or a .zip!</i>")
    for i, f in enumerate(chunk):
        idx = page * FILES_PER_PAGE + i + 1
        lines.append(f"<b>{idx}.</b> <code>{esc(f['rel'])}</code> — {fmt_bytes(f['size'])}")
    return "\n".join(lines), page, tp


def files_kb(entry: BotEntry, files: List[dict], page: int, tp: int, viewer: Optional[User] = None) -> InlineKeyboardMarkup:
    n = entry.name
    chunk = files[page * FILES_PER_PAGE:(page + 1) * FILES_PER_PAGE]
    rows: List[List[InlineKeyboardButton]] = []
    row: List[InlineKeyboardButton] = []
    for i, f in enumerate(chunk):
        idx = page * FILES_PER_PAGE + i
        row.append(btn(str(idx + 1), f"f:o:{n}:{idx}:{file_tag(f['rel'])}", "primary"))
        if len(row) == 4:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    nav = []
    if page > 0:
        nav.append(btn("⬅️ 𝗣𝗿𝗲𝘃", f"f:ls:{n}:{page - 1}", "primary"))
    if page < tp - 1:
        nav.append(btn("𝗡𝗲𝘅𝘁 ➡️", f"f:ls:{n}:{page + 1}", "primary"))
    if nav:
        rows.append(nav)
    rows.append([btn("📥 𝗨𝗽𝗹𝗼𝗮𝗱", f"f:up:{n}", "success"), btn("🗄 𝗭𝗜𝗣", f"f:bz:{n}", "primary"), btn("🗄 𝗧𝗔𝗥", f"f:bt:{n}", "primary")])
    if viewer and viewer.is_admin:
        req = STORE.get_pending_approval_for_bot(n)
        if req:
            aid = req["id"]
            rows.append([
                btn("✅ 𝗔𝗽𝗽𝗿𝗼𝘃𝗲 & 𝗦𝘁𝗮𝗿𝘁", f"adm:apact:{aid}:as", "success"),
                btn("⛔ 𝗥𝗲𝗷𝗲𝗰𝘁", f"adm:apact:{aid}:no", "danger"),
                btn("🛡 𝗤𝘂𝗲𝘂𝗲", "adm:approvals:0", "primary"),
            ])
    rows.append([btn("🔄 𝗥𝗲𝗳𝗿𝗲𝘀𝗵", f"f:ls:{n}:{page}", "primary"), btn("ℹ️ 𝗜𝗻𝗳𝗼", f"b:info:{n}", "primary"), btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")])
    return KB(rows)


def file_detail_kb(name: str, idx: int, tag: str, page: int, viewable: bool) -> InlineKeyboardMarkup:
    first = []
    if viewable:
        first.append(btn("👁 𝗩𝗶𝗲𝘄", f"f:v:{name}:{idx}:{tag}", "primary"))
    first.append(btn("⬇️ 𝗗𝗼𝘄𝗻𝗹𝗼𝗮𝗱", f"f:g:{name}:{idx}:{tag}", "success"))
    first.append(btn("🗑 𝗗𝗲𝗹𝗲𝘁𝗲", f"f:d:{name}:{idx}:{tag}", "danger"))
    return KB([first, [btn("⬅️ 𝗕𝗮𝗰𝗸 𝘁𝗼 𝗙𝗶𝗹𝗲𝘀", f"f:ls:{name}:{page}", "primary")]])


async def resolve_file(entry: BotEntry, idx: int, tag: str) -> Tuple[Optional[Path], Optional[str], str]:
    root, err = bot_root(entry)
    if root is None:
        return None, None, err
    files = await asyncio.to_thread(list_files, root)
    if idx < 0 or idx >= len(files) or file_tag(files[idx]["rel"]) != tag:
        return None, None, "File list changed. Please refresh."
    rel = files[idx]["rel"]
    p = safe_join(root, rel)
    if p is None or not p.is_file():
        return None, None, "File not found."
    return p, rel, ""


def read_text_preview(path: Path, limit: int = 2900) -> Tuple[Optional[str], bool]:
    try:
        with open(path, "rb") as f:
            raw = f.read(limit + 1)
    except Exception:
        return None, False
    if b"\x00" in raw[:2048]:
        return None, False
    return raw[:limit].decode("utf-8", errors="replace"), len(raw) > limit


async def send_path_as_document(context: ContextTypes.DEFAULT_TYPE, chat_id: int, path: Path, filename: str, caption: str = "") -> Tuple[bool, str]:
    try:
        size = path.stat().st_size
    except Exception as e:
        return False, str(e)
    if size > TG_UPLOAD_LIMIT:
        return False, f"File exceeds Telegram limit ({fmt_bytes(size)} > {fmt_bytes(TG_UPLOAD_LIMIT)})."
    try:
        with open(path, "rb") as f:
            await context.bot.send_document(chat_id=chat_id, document=f, filename=filename, caption=caption[:900] or None)
        return True, ""
    except Exception as e:
        return False, str(e)


async def show_files(target, user: User, entry: BotEntry, page: int = 0, edit: bool = False):
    root, err = bot_root(entry)
    if root is None:
        text, kb = f"❌ {esc(err)}", back_menu_kb()
    else:
        files = await asyncio.to_thread(list_files, root)
        total = await asyncio.to_thread(dir_size, root)
        text, page, tp = render_files(entry, files, page, total)
        kb = files_kb(entry, files, page, tp, viewer=user)
    if edit:
        await safe_edit(target, text, kb)
    else:
        await safe_send(target.get_bot(), target.chat_id, text, kb)


async def send_bot_backup(context: ContextTypes.DEFAULT_TYPE, chat_id: int, user: User, entries: List[BotEntry], fmt: str, label: str) -> Tuple[bool, str]:
    lock = _backup_lock(user.user_id)
    if lock.locked():
        return False, "A backup is already running for you. Please wait."
    async with lock:
        fmt = "zip" if fmt == "zip" else "tar.gz"
        ts = time.strftime("%Y%m%d_%H%M%S")
        out = TMP_DIR / f"{sanitize_filename(label)}_backup_{ts}.{fmt}"
        sources, info_bots = [], []
        for e in entries:
            root, _ = bot_root(e)
            if root is None:
                continue
            sources.append((root, e.name))
            info_bots.append({
                "name": e.name, "command": shlex.join(e.command), "ram_limit_mb": e.max_ram_mb,
                "cpu_limit_pct": e.max_cpu, "auto_restart": e.auto_restart,
                "source_file": e.source_file, "env_keys": sorted(e.env.keys()),
            })
        if not sources:
            return False, "Nothing to back up."
        meta = json.dumps({"created_at": fmt_ts(time.time()), "owner_id": user.user_id, "bots": info_bots}, indent=2)
        try:
            count = await asyncio.to_thread(make_archive, sources, fmt, out, {"_backup_info.json": meta})
            size = out.stat().st_size
            if size > TG_UPLOAD_LIMIT:
                return False, f"Backup is {fmt_bytes(size)} (above {fmt_bytes(TG_UPLOAD_LIMIT)} limit)."
            ok, err = await send_path_as_document(
                context, chat_id, out, out.name,
                caption=f"🗄 Backup: {', '.join(e.name for e in entries)[:200]}\n{count} file(s) · {fmt_bytes(size)}",
            )
            return (True, f"Backup sent ({count} files, {fmt_bytes(size)}).") if ok else (False, err)
        except Exception as e:
            log.exception("backup failed")
            return False, str(e)
        finally:
            out.unlink(missing_ok=True)


# =========================================================
# UPLOAD SESSIONS
# =========================================================
def get_upload_session(context: ContextTypes.DEFAULT_TYPE) -> Optional[dict]:
    s = context.user_data.get("upload")
    if not isinstance(s, dict):
        return None
    if time.time() > float(s.get("until", 0)) or s.get("bot") not in STORE.bots:
        context.user_data.pop("upload", None)
        return None
    return s


def render_upload_status(sess: dict, final: bool = False) -> Tuple[str, InlineKeyboardMarkup]:
    name = sess["bot"]
    entry = STORE.bots.get(name)
    used = 0
    if entry:
        root, _ = bot_root(entry)
        if root is not None:
            used = dir_size(root)
    head = "✅ <b>𝐔𝐏𝐋𝐎𝐀𝐃 𝐂𝐎𝐌𝐏𝐋𝐄𝐓𝐄" if final else "📥 <b>𝐔𝐏𝐋𝐎𝐀𝐃 𝐒𝐄𝐒𝐒𝐈𝐎𝐍"
    lines = [
        f"{head} • {esc(name)}</b>",
        f"<code>{THIN}</code>",
        f"✅ Added: <b>{len(sess['added'])}</b>  •  🔁 Replaced: <b>{len(sess['replaced'])}</b>  •  ⚠️ Skipped: <b>{len(sess['skipped'])}</b>",
    ]
    recent = (sess["added"] + sess["replaced"])[-8:]
    if recent:
        lines.append("Recent: " + ", ".join(f"<code>{esc(x)}</code>" for x in recent))
    if sess["skipped"]:
        for nm, why in sess["skipped"][-4:]:
            lines.append(f"• <code>{esc(str(nm)[:50])}</code> — {esc(str(why)[:80])}")
    lines.append(f"💾 Storage: <b>{fmt_bytes(used)} / {fmt_bytes(MAX_BOT_DIR_BYTES)}</b>")
    if final:
        ap = STORE.approval_status_for_bot(entry) if entry else "approved"
        if ap in ("pending", "rejected"):
            status_msg = "⏳ <i>Awaiting admin approval before starting.</i>" if ap == "pending" else "⛔ <i>Rejected by admin.</i>"
            lines.append(status_msg)
            kb = KB([
                [btn("📁 𝗙𝗶𝗹𝗲𝘀", f"f:ls:{name}:0", "primary"), btn("ℹ️ 𝗜𝗻𝗳𝗼", f"b:info:{name}", "primary")],
                [btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")],
            ])
        else:
            running = bool(entry and (PM.get_status(name) or {}).get("running"))
            kb = KB([
                [btn("🔁 𝗥𝗲𝘀𝘁𝗮𝗿𝘁" if running else "▶️ 𝗦𝘁𝗮𝗿𝘁", f"i:{'restart' if running else 'start'}:{name}", "success"),
                 btn("📁 𝗙𝗶𝗹𝗲𝘀", f"f:ls:{name}:0", "primary")],
                [btn("ℹ️ 𝗜𝗻𝗳𝗼", f"b:info:{name}", "primary"), btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")],
            ])
    else:
        lines.append("\n<i>Send more files or a .zip anytime. Tap Done when finished, or Skip to exit.</i>")
        kb = KB([
            [btn("✅ 𝗗𝗼𝗻𝗲", f"f:done:{name}", "success"), btn("⏭ 𝗦𝗸𝗶𝗽", f"f:skip:{name}", "primary")],
            [btn("📁 𝗙𝗶𝗹𝗲𝘀", f"f:ls:{name}:0", "primary")],
        ])
    return "\n".join(lines), kb


async def _push_status(bot, uid: int, sess: dict, delay: float):
    try:
        if delay:
            await asyncio.sleep(delay)
        ref = sess.get("status")
        if not ref:
            return
        text, kb = render_upload_status(sess)
        await bot.edit_message_text(chat_id=ref[0], message_id=ref[1], text=text, reply_markup=kb, parse_mode=ParseMode.HTML)
    except asyncio.CancelledError:
        raise
    except Exception:
        pass


def schedule_status(bot, uid: int, sess: dict):
    _cancel_status_task(uid)
    _STATUS_TASKS[uid] = asyncio.create_task(_push_status(bot, uid, sess, 1.0))


async def begin_upload_session(update: Update, context: ContextTypes.DEFAULT_TYPE, user: User, entry: BotEntry):
    root, err = bot_root(entry)
    if root is None:
        return await safe_send(update.get_bot(), update.effective_chat.id, f"❌ {esc(err)}", back_menu_kb())
    _clear_ui_state(context, user.user_id)
    context.user_data["upload"] = {
        "bot": entry.name, "until": time.time() + UPLOAD_IDLE_SECONDS,
        "added": [], "replaced": [], "skipped": [], "status": None,
    }
    used = await asyncio.to_thread(dir_size, root)
    kb = KB([
        [btn("✅ 𝗗𝗼𝗻𝗲", f"f:done:{entry.name}", "success"), btn("⏭ 𝗦𝗸𝗶𝗽", f"f:skip:{entry.name}", "primary")],
        [btn("📁 𝗙𝗶𝗹𝗲𝘀", f"f:ls:{entry.name}:0", "primary"), btn("ℹ️ 𝗜𝗻𝗳𝗼", f"b:info:{entry.name}", "primary")],
    ])
    await safe_send(
        update.get_bot(),
        update.effective_chat.id,
        f"{E('upload', '📥')} <b>𝐔𝐏𝐋𝐎𝐀𝐃 𝐌𝐎𝐃𝐄 • {esc(entry.name)}</b>\n<code>{LINE}</code>\n\n"
        f"Send your files now (multiple at once or a <code>.zip</code> to auto-extract).\n"
        f"💾 Storage: <b>{fmt_bytes(used)} / {fmt_bytes(MAX_BOT_DIR_BYTES)}</b>\n\n"
        f"<i>Tap <b>Skip</b> if you want to upload later, or <b>Done</b> when finished.</i>",
        kb,
    )


async def upload_into_bot(update: Update, context: ContextTypes.DEFAULT_TYPE, user: User, doc, fname: str, sess: dict):
    entry = STORE.bots.get(sess["bot"])
    if not entry or (entry.owner_id != user.user_id and not user.is_admin):
        context.user_data.pop("upload", None)
        return await safe_send(update.get_bot(), update.effective_chat.id, "❌ Upload target no longer exists.", back_menu_kb())
    root, err = bot_root(entry)
    if root is None:
        return await safe_send(update.get_bot(), update.effective_chat.id, f"❌ {esc(err)}", back_menu_kb())
    sess["until"] = time.time() + UPLOAD_IDLE_SECONDS
    if not sess.get("status"):
        text, kb = render_upload_status(sess)
        m = await safe_send(update.get_bot(), update.effective_chat.id, text, kb)
        sess["status"] = (m.chat_id, m.message_id)

    low = fname.lower()
    if doc.file_size and doc.file_size > TG_DOWNLOAD_LIMIT:
        sess["skipped"].append((fname, f"larger than {fmt_bytes(TG_DOWNLOAD_LIMIT)}"))
    elif not is_allowed_upload(fname, allow_zip=True):
        sess["skipped"].append((fname, "file type not allowed"))
    else:
        tmp = TMP_DIR / f"upl_{user.user_id}_{secrets.token_hex(4)}_{fname}"
        try:
            tg_file = await doc.get_file()
            await tg_file.download_to_drive(custom_path=str(tmp))
            if low.endswith(".zip"):
                res = await asyncio.to_thread(extract_zip_safe, tmp, root)
                sess["added"] += res["added"]
                sess["replaced"] += res["replaced"]
                sess["skipped"] += [(f"{fname}:{n}", why) for n, why in res["skipped"]]
                if res["aborted"]:
                    sess["skipped"].append((fname, res["aborted"]))
            else:
                status, detail = await asyncio.to_thread(store_upload_file, root, fname, tmp)
                if status == "skipped":
                    sess["skipped"].append((fname, detail))
                else:
                    sess["replaced" if status == "replaced" else "added"].append(fname)
        except Exception as e:
            sess["skipped"].append((fname, str(e)))
        finally:
            tmp.unlink(missing_ok=True)
    schedule_status(context.bot, user.user_id, sess)


# =========================================================
# BUTTON-DRIVEN FLOWS (Add Bot, Redeem, Admin Wizards)
# =========================================================
async def start_add_bot_flow(q_or_update, context: ContextTypes.DEFAULT_TYPE, user: User):
    if not user.has_access():
        return await safe_edit(
            q_or_update,
            f"{E('cross', '❌')} <b>NO ACTIVE PLAN</b>\n<code>{THIN}</code>\n\nRedeem a plan key first to create bots.",
            KB([[btn("🔑 𝗥𝗲𝗱𝗲𝗲𝗺 𝗞𝗲𝘆", "m:redeem", "success")], [btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")]]),
        )
    ok, msg = STORE.check_slot(user)
    if not ok:
        return await safe_edit(q_or_update, f"❌ {esc(msg)}", back_menu_kb())
    free = STORE.ram_remaining(user)
    if free is not None and free < MIN_BOT_RAM_MB:
        return await safe_edit(q_or_update, f"❌ Only {max(0, free)} MB RAM left (need at least {MIN_BOT_RAM_MB} MB).", back_menu_kb())
    free_cpu = STORE.cpu_remaining(user)
    if free_cpu is not None and free_cpu < MIN_BOT_CPU:
        return await safe_edit(q_or_update, f"❌ Only {max(0, free_cpu)}% CPU left (need at least {MIN_BOT_CPU}%).", back_menu_kb())
    _clear_ui_state(context, user.user_id)
    context.user_data["ui_state"] = "add_name"
    context.user_data["add"] = {
        "owner_id": user.user_id, "auto": True,
        "ram_mb": DEFAULT_BOT_RAM_MB, "cpu_pct": DEFAULT_BOT_CPU, "env": {},
    }
    await safe_edit(
        q_or_update,
        f"➕ <b>𝐀𝐃𝐃 𝐁𝐎𝐓 (𝟏/𝟔)</b>\n<code>{LINE}</code>\n\nSend a unique <b>bot name</b> (letters, numbers, <code>_</code> or <code>-</code>, max 20 chars):",
        KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]]),
    )


async def show_ram_step(target, user: User, edit: bool = False):
    free = STORE.ram_remaining(user)
    rows: List[List[InlineKeyboardButton]] = []
    if free is not None and free >= MIN_BOT_RAM_MB:
        rows.append([btn(f"⚡ Use Full Remaining ({free} MB)", f"add:ram:{free}", "success")])
    presets = [64, 128, 256, 512, 1024, 2048]
    valid = [p for p in presets if (free is None or p < free) and p <= MAX_BOT_RAM_MB]
    if valid:
        btns = [btn(f"{p} MB", f"add:ram:{p}", "primary") for p in valid]
        rows += [btns[i:i + 3] for i in range(0, len(btns), 3)]
    rows.append([btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")])
    pool_txt = "Unlimited (Admin)" if free is None else f"{free} MB remaining from your key"
    txt = (
        f"🧠 <b>𝐀𝐃𝐃 𝐁𝐎𝐓 (𝟑/𝟔) • 𝐑𝐀𝐌 𝐋𝐈𝐌𝐈𝐓</b>\n<code>{THIN}</code>\n\n"
        f"Available Pool: <b>{pool_txt}</b>\n\n"
        f"Tap a button below OR send a custom number ({MIN_BOT_RAM_MB}–{MAX_BOT_RAM_MB} MB):"
    )
    if edit:
        await safe_edit(target, txt, KB(rows))
    else:
        await safe_send(target.get_bot(), target.chat_id, txt, KB(rows))


async def show_cpu_step(target, user: User, edit: bool = False):
    free = STORE.cpu_remaining(user)
    rows: List[List[InlineKeyboardButton]] = []
    if free is not None and free >= MIN_BOT_CPU:
        rows.append([btn(f"⚡ Use Full Remaining ({free}%)", f"add:cpu:{free}", "success")])
    presets = [25, 50, 100, 150, 200, 400]
    valid = [p for p in presets if (free is None or p < free) and p <= MAX_BOT_CPU]
    if valid:
        btns = [btn(f"{p}%", f"add:cpu:{p}", "primary") for p in valid]
        rows += [btns[i:i + 3] for i in range(0, len(btns), 3)]
    rows.append([btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")])
    pool_txt = "Unlimited (Admin)" if free is None else f"{free}% remaining from your key"
    txt = (
        f"⚡ <b>𝐀𝐃𝐃 𝐁𝐎𝐓 (𝟒/𝟔) • 𝐂𝐏𝐔 𝐋𝐈𝐌𝐈𝐓</b>\n<code>{THIN}</code>\n\n"
        f"Available Pool: <b>{pool_txt}</b>\n"
        f"<i>100% = 1 full core (Pterodactyl style)</i>\n\n"
        f"Tap a button below OR send a custom number ({MIN_BOT_CPU}–{MAX_BOT_CPU}%):"
    )
    if edit:
        await safe_edit(target, txt, KB(rows))
    else:
        await safe_send(target.get_bot(), target.chat_id, txt, KB(rows))


async def show_add_confirm(target, user: User, d: dict, edit: bool = False):
    q = user.quota()
    _, alloc = STORE.usage(user.user_id)
    alloc_cpu = STORE.cpu_usage(user.user_id)
    cpu_pct = int(d.get("cpu_pct", DEFAULT_BOT_CPU))
    pool_after = "Unlimited" if q.unlimited else f"{alloc + d['ram_mb']}/{q.max_ram_mb} MB"
    cpu_after = "Unlimited" if q.unlimited else f"{alloc_cpu + cpu_pct}/{q.max_cpu}%"
    txt = (
        f"📋 <b>𝐂𝐎𝐍𝐅𝐈𝐑𝐌 𝐍𝐄𝐖 𝐁𝐎𝐓</b>\n<code>{LINE}</code>\n\n"
        f"<blockquote>"
        f"▸ Name    : <code>{esc(d['name'])}</code>\n"
        f"▸ Command : <code>{esc(shlex.join(d['command']))}</code>\n"
        f"▸ RAM     : <b>{d['ram_mb']} MB</b> (pool after: {pool_after})\n"
        f"▸ CPU     : <b>{cpu_pct}%</b> (pool after: {cpu_after})\n"
        f"▸ Auto    : <b>{'ON ✅' if d['auto'] else 'OFF ❌'}</b>\n"
        f"▸ Env Vars: <b>{len(d.get('env') or {})}</b>"
        f"</blockquote>"
    )
    kb = KB([[btn("✅ 𝗦𝗮𝘃𝗲 𝗕𝗼𝘁", "add:save", "success"), btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]])
    if edit:
        await safe_edit(target, txt, kb)
    else:
        await safe_send(target.get_bot(), target.chat_id, txt, kb)


async def redeem_key_value(reply_target, context: ContextTypes.DEFAULT_TYPE, user: User, raw_code: str):
    if user.is_admin:
        return await safe_send(reply_target.get_bot(), reply_target.chat_id, "👑 Admins have unlimited access and don't need keys.", back_menu_kb())
    now = time.time()
    fails = [t for t in _REDEEM_FAILS.get(user.user_id, []) if now - t < 600]
    if len(fails) >= 5:
        return await safe_send(reply_target.get_bot(), reply_target.chat_id, "⏳ Too many invalid attempts. Please wait a few minutes.", back_menu_kb())
    code = raw_code.strip().upper()
    k = STORE.keys.get(code)
    if not k:
        fails.append(now)
        _REDEEM_FAILS[user.user_id] = fails
        return await safe_send(reply_target.get_bot(), reply_target.chat_id, "❌ Invalid key code.", KB([[btn("🔁 𝗧𝗿𝘆 𝗔𝗴𝗮𝗶𝗻", "m:redeem", "primary")], [btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")]]))
    if k.get("revoked"):
        return await safe_send(reply_target.get_bot(), reply_target.chat_id, "❌ This key has been revoked.", back_menu_kb())
    if k.get("used_by") and int(k["used_by"]) != user.user_id:
        return await safe_send(reply_target.get_bot(), reply_target.chat_id, "❌ This key was already used by another account.", back_menu_kb())
    if k.get("used_by"):
        return await safe_send(reply_target.get_bot(), reply_target.chat_id, "ℹ️ You have already redeemed this key.", back_menu_kb())

    days = int(k.get("days") or 1)
    kb_bots = int(k.get("max_bots") or 1)
    kb_ram = int(k.get("max_ram_mb") or MIN_PLAN_RAM_MB)
    kb_cpu = int(k.get("max_cpu") or DEFAULT_BOT_CPU)
    if user.has_access():
        user.expires_at = float(user.expires_at) + days * 86400
        user.max_bots = max(user.max_bots, kb_bots)
        user.max_ram_mb = max(user.max_ram_mb, kb_ram)
        user.max_cpu = max(user.max_cpu, kb_cpu)
    else:
        user.expires_at = now + days * 86400
        user.max_bots = kb_bots
        user.max_ram_mb = kb_ram
        user.max_cpu = kb_cpu
    user.plan_name = f"Key-{days}d"
    k["used_by"] = user.user_id
    k["used_at"] = now
    _REDEEM_FAILS.pop(user.user_id, None)
    STORE.save()
    await safe_send(
        reply_target.get_bot(),
        reply_target.chat_id,
        f"{E('sparkle', '🎉')} <b>𝐊𝐄𝐘 𝐀𝐂𝐓𝐈𝐕𝐀𝐓𝐄𝐃</b>\n<code>{LINE}</code>\n\n"
        f"<blockquote>"
        f"▸ Added    : <b>+{days} day(s)</b>\n"
        f"▸ Max Bots : <b>{user.max_bots}</b>\n"
        f"▸ RAM Pool : <b>{user.max_ram_mb} MB</b>\n"
        f"▸ CPU Pool : <b>{user.max_cpu}%</b>\n"
        f"▸ Expires  : <b>{fmt_ts(user.expires_at)}</b>"
        f"</blockquote>",
        main_menu_kb(user),
    )


# =========================================================
# DOCUMENT & TEXT HANDLERS (ALL BUTTON FLOWS)
# =========================================================
def unique_bot_name(base: str) -> str:
    base = sanitize_bot_name(base) or "bot1"
    name, idx = base, 2
    while name in STORE.bots:
        suffix = str(idx)
        name = f"{base[:20 - len(suffix)]}{suffix}"
        idx += 1
    return name


async def _download_to_tmp(doc, user: User, fname: str) -> Path:
    tmp = TMP_DIR / f"new_{user.user_id}_{secrets.token_hex(4)}_{fname}"
    tg_file = await doc.get_file()
    await tg_file.download_to_drive(custom_path=str(tmp))
    return tmp


async def notify_admins_bot_approval(bot, user: User, entry: BotEntry, req: dict):
    aid = req["id"]
    bname = entry.name
    handle = f"@{esc(user.username)}" if user.username else f"<code>{user.user_id}</code>"
    src = esc(str(req.get("source") or "upload"))
    src_file = f"\n▸ File    : <code>{esc(entry.source_file)}</code>" if entry.source_file else ""
    alert = (
        f"🛡 <b>𝐁𝐎𝐓 𝐀𝐏𝐏𝐑𝐎𝐕𝐀𝐋 𝐑𝐄𝐐𝐔𝐄𝐒𝐓 #{aid}</b>\n"
        f"<code>{LINE}</code>\n\n"
        f"<blockquote>"
        f"▸ Bot     : <code>{esc(bname)}</code> ({src})\n"
        f"▸ Owner   : {handle} (<code>{user.user_id}</code>)\n"
        f"▸ Limits  : <b>{entry.max_ram_mb} MB</b> · <b>{entry.max_cpu}%</b>\n"
        f"▸ Command : <code>{esc(shlex.join(entry.command))}</code>{src_file}"
        f"</blockquote>\n"
        f"<i>Inspect the bot's files before approving or rejecting.</i>"
    )
    akb = KB([
        [btn("📁 𝗜𝗻𝘀𝗽𝗲𝗰𝘁 𝗙𝗶𝗹𝗲𝘀", f"f:ls:{bname}:0", "primary")],
        [btn("✅ 𝗔𝗽𝗽𝗿𝗼𝘃𝗲 & 𝗦𝘁𝗮𝗿𝘁", f"adm:apact:{aid}:as", "success"), btn("✔️ 𝗔𝗽𝗽𝗿𝗼𝘃𝗲", f"adm:apact:{aid}:ok", "success")],
        [btn("⛔ 𝗥𝗲𝗷𝗲𝗰𝘁", f"adm:apact:{aid}:no", "danger"), btn("🛡 𝗔𝗹𝗹 𝗣𝗲𝗻𝗱𝗶𝗻𝗴", "adm:approvals:0", "primary")],
    ])
    for admin_id in set(STORE.admins) | ({STORE.owner_id} if STORE.owner_id else set()):
        try:
            await safe_send(bot, admin_id, alert, akb)
        except TelegramError:
            pass


async def finalize_new_bot(
    update: Update, user: User, name: str, bot_dir: Path, command: List[str],
    ram: int, ram_note: str, source_file: str, extra: str = "",
    cpu: int = DEFAULT_BOT_CPU, cpu_note: str = "",
):
    is_adm = bool(user.is_admin or STORE.is_admin(user.user_id))
    entry = BotEntry(
        name=name, owner_id=user.user_id, command=command, workdir=str(bot_dir),
        auto_restart=True, max_ram_mb=ram, max_cpu=cpu, source_file=source_file,
        approval_status="approved" if is_adm else "pending",
    )
    STORE.bots[name] = entry
    STORE.save()
    await asyncio.to_thread(create_per_bot_backup, entry, "upload")
    if is_adm:
        kb = KB([
            [btn("▶️ 𝗦𝘁𝗮𝗿𝘁", f"b:start:{name}", "success"), btn("📥 𝗨𝗽𝗹𝗼𝗮𝗱 𝗠𝗼𝗿𝗲", f"f:up:{name}", "primary")],
            [btn("📁 𝗙𝗶𝗹𝗲𝘀", f"f:ls:{name}:0", "primary"), btn("ℹ️ 𝗜𝗻𝗳𝗼", f"b:info:{name}", "primary")],
        ])
        text = (
            f"{E('check', '✅')} <b>𝐁𝐎𝐓 𝐀𝐃𝐃𝐄𝐃 • {esc(name)}</b>\n<code>{LINE}</code>\n\n"
            f"<blockquote>▸ Command : <code>{esc(shlex.join(command))}</code>\n▸ RAM     : <b>{ram} MB</b>\n▸ CPU     : <b>{cpu}%</b></blockquote>"
        )
    else:
        req = STORE.add_bot_approval(user, entry, source="upload")
        await notify_admins_bot_approval(update.get_bot(), user, entry, req)
        kb = KB([
            [btn("📥 𝗨𝗽𝗹𝗼𝗮𝗱 𝗠𝗼𝗿𝗲", f"f:up:{name}", "primary"), btn("📁 𝗙𝗶𝗹𝗲𝘀", f"f:ls:{name}:0", "primary")],
            [btn("ℹ️ 𝗜𝗻𝗳𝗼", f"b:info:{name}", "primary"), btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")],
        ])
        text = (
            f"⏳ <b>𝐁𝐎𝐓 𝐒𝐔𝐁𝐌𝐈𝐓𝐓𝐄𝐃 • {esc(name)}</b>\n<code>{LINE}</code>\n\n"
            f"<blockquote>▸ Status  : <b>Pending Admin Approval</b> (#{req['id']})\n▸ Command : <code>{esc(shlex.join(command))}</code>\n▸ RAM     : <b>{ram} MB</b>\n▸ CPU     : <b>{cpu}%</b></blockquote>\n"
            f"<i>An admin will inspect and approve your bot before it can start. You'll be notified once reviewed.</i>"
        )
    if ram_note:
        text += f"\nℹ️ <i>{esc(ram_note)}</i>"
    if cpu_note:
        text += f"\nℹ️ <i>{esc(cpu_note)}</i>"
    if extra:
        text += f"\n{extra}"
    await safe_send(update.get_bot(), update.effective_chat.id, text, kb)


@require_user
async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = get_actor(update)
    doc = update.message.document
    if not doc:
        return

    # Broadcast accepts documents too
    if context.user_data.get("ui_state") == "adm_bc" and user.is_admin:
        context.user_data["bc_draft"] = (update.effective_chat.id, update.message.message_id)
        context.user_data.pop("ui_state", None)
        n = sum(1 for u in STORE.users.values() if not u.is_banned)
        return await safe_send(
            update.get_bot(), update.effective_chat.id,
            f"📢 Send this broadcast message to <b>{n}</b> user(s)?",
            KB([[btn("🚀 𝗦𝗲𝗻𝗱 𝗡𝗼𝘄", "adm:bcsend", "success"), btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:home", "danger")]]),
        )

    fname = sanitize_filename(doc.file_name or "")
    low = fname.lower()
    sess = get_upload_session(context)
    if sess:
        return await upload_into_bot(update, context, user, doc, fname, sess)

    if not low.endswith((".py", ".sh", ".zip")):
        return await safe_send(
            update.get_bot(), update.effective_chat.id,
            "ℹ️ Drop a <code>.py</code>, <code>.sh</code>, or <code>.zip</code> file to host a new bot, or tap <b>Upload</b> to add files to an existing bot.",
            back_menu_kb(),
        )
    if not user.has_access():
        return await safe_send(update.get_bot(), update.effective_chat.id, "❌ No active plan. Tap <b>Redeem Key</b> first.", KB([[btn("🔑 𝗥𝗲𝗱𝗲𝗲𝗺 𝗞𝗲𝘆", "m:redeem", "success")]]))
    if doc.file_size and doc.file_size > TG_DOWNLOAD_LIMIT:
        return await safe_send(update.get_bot(), update.effective_chat.id, f"❌ File exceeds {fmt_bytes(TG_DOWNLOAD_LIMIT)}.", back_menu_kb())

    ok_slot, err_slot = STORE.check_slot(user)
    if not ok_slot:
        return await safe_send(update.get_bot(), update.effective_chat.id, f"❌ {esc(err_slot)}", back_menu_kb())
    ram, note = STORE.default_upload_ram(user)
    if ram is None:
        return await safe_send(update.get_bot(), update.effective_chat.id, f"❌ {esc(note)}", back_menu_kb())
    cpu, cpu_note = STORE.default_upload_cpu(user)
    if cpu is None:
        return await safe_send(update.get_bot(), update.effective_chat.id, f"❌ {esc(cpu_note)}", back_menu_kb())

    bot_name = unique_bot_name(Path(fname).stem)
    bot_dir = HOSTED_DIR / str(user.user_id) / bot_name
    loader = await animate_load(update, f"Deploying & scanning {bot_name}...", delay=0.18)
    tmp: Optional[Path] = None
    try:
        tmp = await _download_to_tmp(doc, user, fname)
        bot_dir.mkdir(parents=True, exist_ok=True)
        if low.endswith(".zip"):
            res = await asyncio.to_thread(extract_zip_safe, tmp, bot_dir)
            report = format_security_report(res)
            files_in = res["added"] + res["replaced"]
            if not files_in:
                shutil.rmtree(bot_dir, ignore_errors=True)
                msg_txt = f"❌ <b>ZIP rejected by security scanner.</b>\n\n{report}"
                if loader:
                    return await safe_edit(loader, msg_txt, back_menu_kb())
                return await safe_send(update.get_bot(), update.effective_chat.id, msg_txt, back_menu_kb())
            entry_file = guess_entry_file(bot_dir) or "main.py"
            extra = report
            if not (bot_dir / entry_file).is_file():
                extra += "\n⚠️ Open <b>Info → Set Cmd</b> to choose your start file."
            if loader:
                try:
                    await loader.delete()
                except TelegramError:
                    pass
            await finalize_new_bot(update, user, bot_name, bot_dir, [sys.executable, "-u", entry_file], ram, note, entry_file, extra, cpu=cpu, cpu_note=cpu_note)
        else:
            status, detail = await asyncio.to_thread(store_upload_file, bot_dir.resolve(), fname, tmp)
            tmp = None
            if status == "skipped":
                shutil.rmtree(bot_dir, ignore_errors=True)
                msg_txt = f"⛔ <b>Upload blocked by security:</b> {esc(detail)}"
                if loader:
                    return await safe_edit(loader, msg_txt, back_menu_kb())
                return await safe_send(update.get_bot(), update.effective_chat.id, msg_txt, back_menu_kb())
            cmd = [sys.executable, "-u", fname] if low.endswith(".py") else ["sh", fname]
            if loader:
                try:
                    await loader.delete()
                except TelegramError:
                    pass
            await finalize_new_bot(update, user, bot_name, bot_dir, cmd, ram, note, fname, cpu=cpu, cpu_note=cpu_note)
    except Exception as e:
        shutil.rmtree(bot_dir, ignore_errors=True)
        if loader:
            await safe_edit(loader, f"❌ Deploy failed: {esc(e)}", back_menu_kb())
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


@require_user
async def handle_non_text_bc(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = get_actor(update)
    if context.user_data.get("ui_state") == "adm_bc" and user.is_admin:
        context.user_data["bc_draft"] = (update.effective_chat.id, update.message.message_id)
        context.user_data.pop("ui_state", None)
        n = sum(1 for u in STORE.users.values() if not u.is_banned)
        return await safe_send(
            update.get_bot(), update.effective_chat.id,
            f"📢 Send this broadcast message to <b>{n}</b> user(s)?",
            KB([[btn("🚀 𝗦𝗲𝗻𝗱 𝗡𝗼𝘄", "adm:bcsend", "success"), btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:home", "danger")]]),
        )
    if context.user_data.get("ui_state") == "adm_fjadd" and user.is_admin:
        fo = update.message.forward_origin
        if fo is not None and getattr(fo, "chat", None):
            return await _admin_add_channel_ref(update.message, context, str(fo.chat.id))


async def _admin_add_channel_ref(msg, context: ContextTypes.DEFAULT_TYPE, raw_ref: str, custom_link: str = ""):
    ref = parse_chat_ref(raw_ref)
    if ref is None:
        return await safe_send(msg.get_bot(), msg.chat_id, "❌ Invalid channel. Send @username, -100… ID, or forward a channel post.", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:fj", "danger")]]))
    try:
        chat = await context.bot.get_chat(ref)
    except TelegramError as e:
        return await safe_send(msg.get_bot(), msg.chat_id, f"❌ Cannot access chat: {esc(e)}\nMake sure this bot is added as Admin.", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:fj", "danger")]]))
    link = custom_link or (f"https://t.me/{chat.username}" if getattr(chat, "username", None) else (getattr(chat, "invite_link", None) or ""))
    if not link:
        try:
            link = await context.bot.export_chat_invite_link(chat.id)
        except TelegramError:
            link = ""
    entry = {"chat": str(chat.id), "title": chat.title or str(chat.id), "link": link, "username": getattr(chat, "username", "") or ""}
    STORE.force_channels = [c for c in STORE.force_channels if str(c.get("chat")) != entry["chat"]] + [entry]
    STORE.save()
    JOIN.forget()
    context.user_data.pop("ui_state", None)
    txt, kb = render_channels_admin()
    await safe_send(msg.get_bot(), msg.chat_id, f"✅ Added <b>{esc(entry['title'])}</b>!\n\n{txt}", kb)


@require_user
async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = get_actor(update)
    m = update.message
    txt = (m.text or "").strip()
    ud = context.user_data
    st = ud.get("ui_state")

    # Forwarded channel post for Force Join add
    if st == "adm_fjadd" and user.is_admin:
        fo = m.forward_origin
        if fo is not None and getattr(fo, "chat", None):
            return await _admin_add_channel_ref(m, context, str(fo.chat.id))
        parts = txt.split()
        return await _admin_add_channel_ref(m, context, parts[0], parts[1] if len(parts) > 1 and parts[1].startswith("http") else "")

    # Broadcast draft
    if st == "adm_bc" and user.is_admin:
        ud["bc_draft"] = (m.chat_id, m.message_id)
        ud.pop("ui_state", None)
        n = sum(1 for u in STORE.users.values() if not u.is_banned)
        return await safe_send(
            m.get_bot(), m.chat_id,
            f"📢 Preview ready.\nSend this broadcast to <b>{n}</b> user(s)?",
            KB([[btn("🚀 𝗦𝗲𝗻𝗱 𝗡𝗼𝘄", "adm:bcsend", "success"), btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:home", "danger")]]),
        )

    # Redeem key
    if st == "redeem":
        ud.pop("ui_state", None)
        return await redeem_key_value(m, context, user, txt)

    # Request Key note submission
    if st == "reqkey_note":
        ud.pop("ui_state", None)
        return await submit_key_request(m, context.bot, user, "" if txt == "-" else txt)

    # Add Bot wizard
    if st == "add_name":
        name = sanitize_bot_name(txt)
        if not name or not NAME_RE.match(name):
            return await safe_send(m.get_bot(), m.chat_id, "❌ Use A-Z, 0-9, _ or - (max 20 chars). Send again:", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]]))
        if name in STORE.bots:
            return await safe_send(m.get_bot(), m.chat_id, "❌ Name already taken. Send another:", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]]))
        ud["add"]["name"] = name
        ud["add"]["workdir"] = str(isolated_bot_dir(user.user_id, name))
        ud["ui_state"] = "add_cmd"
        return await safe_send(
            m.get_bot(), m.chat_id,
            f"⚙️ <b>𝐀𝐃𝐃 𝐁𝐎𝐓 (𝟐/𝟔) • 𝐂𝐎𝐌𝐌𝐀𝐍𝐃</b>\n<code>{THIN}</code>\n\nSend the start command (e.g. <code>python bot.py</code>), or tap <b>Skip</b> for <code>python main.py</code>:",
            KB([[btn("⏭ 𝗦𝗸𝗶𝗽 (main.py)", "add:cmdskip", "primary")], [btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]]),
        )
    if st == "add_cmd":
        cmd = normalize_command(txt)
        if not cmd:
            return await safe_send(m.get_bot(), m.chat_id, "❌ Invalid command. Example: <code>python bot.py</code>", KB([[btn("⏭ 𝗦𝗸𝗶𝗽 (main.py)", "add:cmdskip", "primary")], [btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]]))
        leaked, reason = scan_text_leak(txt)
        if leaked:
            return await safe_send(m.get_bot(), m.chat_id, f"⛔ {esc(reason)}", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]]))
        ud["add"]["command"] = cmd
        ud["ui_state"] = "add_ram"
        return await show_ram_step(m, user, edit=False)
    if st == "add_ram":
        try:
            ram = DEFAULT_BOT_RAM_MB if txt == "-" else int(txt)
        except ValueError:
            return await safe_send(m.get_bot(), m.chat_id, "❌ Send a whole number of MB.", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]]))
        ok, err = STORE.check_ram(user, ram)
        if not ok:
            return await safe_send(m.get_bot(), m.chat_id, f"❌ {esc(err)}", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]]))
        ud["add"]["ram_mb"] = ram
        ud["ui_state"] = "add_cpu"
        return await show_cpu_step(m, user, edit=False)
    if st == "add_cpu":
        raw_cpu = txt.rstrip("%").strip()
        try:
            cpu = DEFAULT_BOT_CPU if raw_cpu == "-" else int(raw_cpu)
        except ValueError:
            return await safe_send(m.get_bot(), m.chat_id, "❌ Send a whole number for CPU %.", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]]))
        ok, err = STORE.check_cpu(user, cpu)
        if not ok:
            return await safe_send(m.get_bot(), m.chat_id, f"❌ {esc(err)}", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]]))
        ud["add"]["cpu_pct"] = cpu
        ud.pop("ui_state", None)
        return await safe_send(
            m.get_bot(), m.chat_id,
            f"🔁 <b>𝐀𝐃𝐃 𝐁𝐎𝐓 (𝟓/𝟔) • 𝐀𝐔𝐓𝐎-𝐑𝐄𝐒𝐓𝐀𝐑𝐓</b>\n<code>{THIN}</code>\n\nRAM: <b>{ud['add']['ram_mb']} MB</b>  •  CPU: <b>{cpu}%</b>\nAutomatically restart if this bot crashes?",
            KB([[btn("✅ 𝗬𝗲𝘀 (𝗢𝗡)", "add:auto:yes", "success"), btn("❌ 𝗡𝗼 (𝗢𝗙𝗙)", "add:auto:no", "danger")]]),
        )
    if st == "add_env":
        env, err = parse_env_text(txt)
        if err:
            return await safe_send(m.get_bot(), m.chat_id, f"❌ {esc(err)} Send again or tap Skip:", KB([[btn("⏭ 𝗦𝗸𝗶𝗽", "add:envskip", "primary")], [btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]]))
        for k, v in env.items():
            leak, reason = scan_text_leak(f"{k}={v}")
            if leak:
                _clear_ui_state(context, user.user_id)
                return await safe_send(m.get_bot(), m.chat_id, f"⛔ {esc(reason)}", back_menu_kb())
        ud["add"]["env"] = env
        ud.pop("ui_state", None)
        return await show_add_confirm(m, user, ud["add"], edit=False)

    # Set RAM / Set CPU / Set Cmd from Bot Info buttons
    if st == "set_ram":
        name = (ud.get("ui_data") or {}).get("bot")
        entry = owned_bot(user, name)
        if not entry:
            ud.pop("ui_state", None)
            return await safe_send(m.get_bot(), m.chat_id, "❌ Bot not found.", back_menu_kb())
        try:
            new_mb = int(txt)
        except ValueError:
            return await safe_send(m.get_bot(), m.chat_id, "❌ Send a whole number of MB.", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"b:info:{name}", "danger")]]))
        owner = STORE.users.get(entry.owner_id) or STORE.get_or_create(entry.owner_id)
        ok, err = STORE.check_ram(owner, new_mb, exclude=entry.name)
        if not ok:
            return await safe_send(m.get_bot(), m.chat_id, f"❌ {esc(err)}", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"b:info:{name}", "danger")]]))
        old = entry.max_ram_mb
        entry.max_ram_mb = new_mb
        STORE.save()
        ud.pop("ui_state", None)
        s = PM.get_status(name)
        return await safe_send(m.get_bot(), m.chat_id, render_info(s, f"✅ RAM updated: {old} → {new_mb} MB"), info_kb(s, viewer=user))

    if st == "set_cpu":
        name = (ud.get("ui_data") or {}).get("bot")
        entry = owned_bot(user, name)
        if not entry:
            ud.pop("ui_state", None)
            return await safe_send(m.get_bot(), m.chat_id, "❌ Bot not found.", back_menu_kb())
        try:
            new_cpu = int(txt.rstrip("%").strip())
        except ValueError:
            return await safe_send(m.get_bot(), m.chat_id, "❌ Send a whole number for CPU %.", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"b:info:{name}", "danger")]]))
        owner = STORE.users.get(entry.owner_id) or STORE.get_or_create(entry.owner_id)
        ok, err = STORE.check_cpu(owner, new_cpu, exclude=entry.name)
        if not ok:
            return await safe_send(m.get_bot(), m.chat_id, f"❌ {esc(err)}", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"b:info:{name}", "danger")]]))
        old = entry.max_cpu
        entry.max_cpu = new_cpu
        STORE.save()
        ud.pop("ui_state", None)
        s = PM.get_status(name)
        return await safe_send(m.get_bot(), m.chat_id, render_info(s, f"✅ CPU limit updated: {old}% → {new_cpu}%"), info_kb(s, viewer=user))

    if st == "set_cmd":
        name = (ud.get("ui_data") or {}).get("bot")
        entry = owned_bot(user, name)
        if not entry:
            ud.pop("ui_state", None)
            return await safe_send(m.get_bot(), m.chat_id, "❌ Bot not found.", back_menu_kb())
        cmd = normalize_command(txt)
        if not cmd:
            return await safe_send(m.get_bot(), m.chat_id, "❌ Invalid command. Example: <code>python main.py</code>", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"b:info:{name}", "danger")]]))
        leaked, reason = scan_text_leak(txt)
        if leaked:
            return await safe_send(m.get_bot(), m.chat_id, f"⛔ {esc(reason)}", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"b:info:{name}", "danger")]]))
        entry.command = cmd
        STORE.save()
        ud.pop("ui_state", None)
        s = PM.get_status(name)
        return await safe_send(m.get_bot(), m.chat_id, render_info(s, "✅ Command updated. Restart to apply."), info_kb(s, viewer=user))

    # Admin button-driven inputs
    if user.is_admin:
        if st == "adm_finduser":
            if not txt.lstrip("-").isdigit():
                return await safe_send(m.get_bot(), m.chat_id, "❌ Send a numeric User ID.", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:users:0", "danger")]]))
            tgt = STORE.get_or_create(int(txt))
            ud.pop("ui_state", None)
            return await safe_send(m.get_bot(), m.chat_id, render_user_detail(tgt), user_detail_kb(user, tgt))

        if st == "adm_ugrant_custom":
            parts = txt.split()
            if len(parts) < 4 or not all(p.isdigit() for p in parts[:4]):
                return await safe_send(m.get_bot(), m.chat_id, "❌ Format: <code>DAYS BOTS RAM_MB CPU_PCT</code>\nExample: <code>30 2 512 100</code>", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:users:0", "danger")]]))
            uid = (ud.get("ui_data") or {}).get("uid")
            days, max_bots, max_ram, max_cpu = int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3])
            if days < 1 or max_bots < 1 or max_ram < MIN_PLAN_RAM_MB or max_cpu < MIN_PLAN_CPU:
                return await safe_send(m.get_bot(), m.chat_id, f"❌ Min: 1 day, 1 bot, {MIN_PLAN_RAM_MB} MB, {MIN_PLAN_CPU}% CPU.", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:users:0", "danger")]]))
            tgt = STORE.get_or_create(uid)
            base = max(time.time(), float(tgt.expires_at or 0))
            tgt.expires_at = base + days * 86400
            tgt.max_bots = max_bots
            tgt.max_ram_mb = max_ram
            tgt.max_cpu = max_cpu
            tgt.plan_name = f"Admin-{days}d"
            STORE.save()
            ud.pop("ui_state", None)
            return await safe_send(m.get_bot(), m.chat_id, f"✅ Plan updated!\n\n{render_user_detail(tgt)}", user_detail_kb(user, tgt))

        if st == "adm_uquota_custom":
            parts = txt.split()
            if len(parts) < 3 or not all(p.isdigit() for p in parts[:3]):
                return await safe_send(m.get_bot(), m.chat_id, "❌ Format: <code>BOTS RAM_MB CPU_PCT [DAYS]</code>\nExample: <code>3 1024 150</code>", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:users:0", "danger")]]))
            uid = (ud.get("ui_data") or {}).get("uid")
            max_bots, max_ram, max_cpu = int(parts[0]), int(parts[1]), int(parts[2])
            days = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else None
            if max_bots < 1 or max_ram < MIN_PLAN_RAM_MB or max_cpu < MIN_PLAN_CPU:
                return await safe_send(m.get_bot(), m.chat_id, f"❌ Min: 1 bot, {MIN_PLAN_RAM_MB} MB, {MIN_PLAN_CPU}% CPU.", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:users:0", "danger")]]))
            tgt = STORE.get_or_create(uid)
            tgt.max_bots = max_bots
            tgt.max_ram_mb = max_ram
            tgt.max_cpu = max_cpu
            if days:
                base = max(time.time(), float(tgt.expires_at or 0))
                tgt.expires_at = base + days * 86400
            STORE.save()
            ud.pop("ui_state", None)
            return await safe_send(m.get_bot(), m.chat_id, f"✅ Quota updated!\n\n{render_user_detail(tgt)}", user_detail_kb(user, tgt))

        if st == "adm_keygen_custom":
            parts = txt.split()
            if len(parts) < 4 or not all(p.isdigit() for p in parts[:4]):
                return await safe_send(m.get_bot(), m.chat_id, "❌ Format: <code>DAYS BOTS RAM_MB CPU_PCT [COUNT]</code>\nExample: <code>30 2 512 100 5</code>", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:keys:unused:0", "danger")]]))
            days, max_bots, max_ram, max_cpu = int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3])
            cnt = int(parts[4]) if len(parts) > 4 and parts[4].isdigit() else 1
            if days < 1 or max_bots < 1 or max_ram < MIN_PLAN_RAM_MB or max_cpu < MIN_PLAN_CPU or not (1 <= cnt <= 20):
                return await safe_send(m.get_bot(), m.chat_id, f"❌ Check limits: DAYS≥1, BOTS≥1, RAM≥{MIN_PLAN_RAM_MB}, CPU≥{MIN_PLAN_CPU}%, COUNT 1-20.", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:keys:unused:0", "danger")]]))
            ud.pop("ui_state", None)
            return await _create_and_send_keys(m, user.user_id, days, max_bots, max_ram, cnt, max_cpu=max_cpu)

        if st == "adm_setsupport":
            url = normalize_url_or_handle(txt)
            if not url:
                return await safe_send(m.get_bot(), m.chat_id, "❌ Send a valid <code>@username</code> or <code>https://t.me/...</code> link.", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:supportcfg", "danger")]]))
            STORE.support_url = url
            STORE.save()
            ud.pop("ui_state", None)
            t, k = render_support_settings()
            return await safe_send(m.get_bot(), m.chat_id, f"✅ Support link saved!\n\n{t}", k)

        if st == "adm_setreqlink":
            url = normalize_url_or_handle(txt)
            if not url:
                return await safe_send(m.get_bot(), m.chat_id, "❌ Send a valid <code>@username</code> or <code>https://t.me/...</code> link.", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:supportcfg", "danger")]]))
            STORE.request_contact_url = url
            STORE.save()
            ud.pop("ui_state", None)
            t, k = render_support_settings()
            return await safe_send(m.get_bot(), m.chat_id, f"✅ Request Key contact saved!\n\n{t}", k)

        if st == "adm_cmd" and user.user_id == STORE.owner_id:
            ud["pending_cmd"] = txt
            ud.pop("ui_state", None)
            return await safe_send(
                m.get_bot(), m.chat_id,
                f"⚠️ <b>CONFIRM SHELL COMMAND</b>\n<code>{THIN}</code>\n\n<code>{esc(txt)}</code>",
                KB([[btn("✅ 𝗥𝘂𝗻", "cmd:run", "danger"), btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:home", "primary")]]),
            )

    # Default reply when idle
    sess = get_upload_session(context)
    if sess:
        return await safe_send(m.get_bot(), m.chat_id, f"📥 Upload session active for <b>{esc(sess['bot'])}</b>. Send files or tap Done.", KB([[btn("✅ 𝗗𝗼𝗻𝗲", f"f:done:{sess['bot']}", "success")]]))
    await safe_send(m.get_bot(), m.chat_id, render_menu(user), main_menu_kb(user))


async def submit_key_request(reply_target, bot, user: User, note: str = ""):
    if not STORE.key_requests_enabled:
        txt = "ℹ️ Key requests are currently closed."
        if hasattr(reply_target, "edit_message_text"):
            return await safe_edit(reply_target, txt, back_menu_kb())
        return await safe_send(bot, reply_target.chat_id, txt, back_menu_kb())
    req = STORE.add_key_request(user, note)
    rid = req["id"]
    handle = f"@{esc(user.username)}" if user.username else f"<code>{user.user_id}</code>"
    note_line = f"\n▸ Note   : <i>{esc(req['note'])}</i>" if req["note"] else ""
    alert = (
        f"📩 <b>𝐍𝐄𝐖 𝐊𝐄𝐘 𝐑𝐄𝐐𝐔𝐄𝐒𝐓 #{rid}</b>\n"
        f"<code>{LINE}</code>\n\n"
        f"<blockquote>"
        f"▸ User   : {handle} (<code>{user.user_id}</code>)\n"
        f"▸ Plan   : <b>{esc(user.plan_name)}</b> ({access_badge(user)}){note_line}"
        f"</blockquote>"
    )
    akb = KB([
        [btn("🎁 Grant 7d (256MB/50%)", f"adm:reqact:{rid}:g7", "success"), btn("🎁 Grant 30d (512MB/100%)", f"adm:reqact:{rid}:g30", "success")],
        [btn("🔑 Send 30d Key", f"adm:reqact:{rid}:key", "primary"), btn("✖️ Decline", f"adm:reqact:{rid}:no", "danger")],
        [btn("📩 All Requests", "adm:reqs", "primary")],
    ])
    for aid in set(STORE.admins) | ({STORE.owner_id} if STORE.owner_id else set()):
        try:
            await safe_send(bot, aid, alert, akb)
        except TelegramError:
            pass
    done_txt = (
        f"✅ <b>Key Request Sent (#{rid})!</b>\n"
        f"<code>{THIN}</code>\n\n"
        f"Admins have been notified and can approve your plan or send a key right away."
    )
    kb = KB([[btn("🆘 𝗦𝘂𝗽𝗽𝗼𝗿𝘁", "m:support", "primary"), btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")]])
    if hasattr(reply_target, "edit_message_text"):
        await safe_edit(reply_target, done_txt, kb)
    else:
        await safe_send(bot, reply_target.chat_id, done_txt, kb)


async def _create_and_send_keys(target, creator_id: int, days: int, max_bots: int, max_ram: int, count: int, max_cpu: int = DEFAULT_BOT_CPU):
    created = []
    for _ in range(count):
        code = gen_key_code()
        while code in STORE.keys:
            code = gen_key_code()
        STORE.keys[code] = {
            "days": days, "max_bots": max_bots, "max_ram_mb": max_ram, "max_cpu": max_cpu,
            "created_by": creator_id, "created_at": time.time(),
            "used_by": None, "used_at": None, "revoked": False,
        }
        created.append(code)
    STORE.save()
    lines = [
        f"{E('key', '🔑')} <b>{len(created)} 𝐊𝐄𝐘(𝐒) 𝐆𝐄𝐍𝐄𝐑𝐀𝐓𝐄𝐃</b>",
        f"<code>{LINE}</code>",
        f"<blockquote>▸ Plan: <b>{days}d • {max_bots} bot(s) • {max_ram} MB RAM • {max_cpu}% CPU</b></blockquote>",
        "",
    ]
    for c in created:
        lines.append(f"<code>{c}</code>")
    lines.append("\n<i>Tap a key to copy it.</i>")
    kb = KB([[btn("🔑 𝗞𝗲𝘆𝘀 𝗦𝘁𝘂𝗱𝗶𝗼", "adm:keys:unused:0", "primary"), btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]])
    if hasattr(target, "edit_message_text"):
        await safe_edit(target, "\n".join(lines), kb)
    else:
        await safe_send(target.get_bot(), target.chat_id, "\n".join(lines), kb)


# =========================================================
# BROADCAST & BACKUP WORKERS
# =========================================================
async def do_broadcast(bot, admin_chat: int, src_chat: int, src_msg: int):
    sent = failed = 0
    for uid, u in list(STORE.users.items()):
        if u.is_banned:
            continue
        try:
            await bot.copy_message(uid, src_chat, src_msg)
            sent += 1
        except (Forbidden, TelegramError):
            failed += 1
        await asyncio.sleep(0.05)
    try:
        await safe_send(
            bot, admin_chat,
            f"📢 <b>𝐁𝐑𝐎𝐀𝐃𝐂𝐀𝐒𝐓 𝐂𝐎𝐌𝐏𝐋𝐄𝐓𝐄</b>\n<code>{THIN}</code>\n\n"
            f"<blockquote>▸ Delivered : <b>{sent}</b>\n▸ Failed    : <b>{failed}</b></blockquote>",
            KB([[btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]]),
        )
    except TelegramError:
        pass


def _tar_filter(ti: tarfile.TarInfo):
    if ti.issym() or ti.islnk() or "__pycache__" in ti.name:
        return None
    return ti


def _build_admin_backup(path: Path, full: bool):
    with tarfile.open(path, "w:gz") as tar:
        if CONFIG_PATH.exists():
            tar.add(CONFIG_PATH, arcname="host_config.json")
        if STATE_PATH.exists():
            tar.add(STATE_PATH, arcname="host_state.json")
        for lf in LOGS_DIR.glob("*.log*"):
            if lf.is_file():
                tar.add(lf, arcname=f"logs/{lf.name}")
        if full and HOSTED_DIR.exists():
            tar.add(HOSTED_DIR, arcname="hosted_bots", recursive=True, filter=_tar_filter)


# =========================================================
# COMMANDS (Role-Separated "/" Menu + Single-Message Boot)
# =========================================================
USER_COMMANDS = [
    ("start", "Open Host Manager dashboard"),
    ("bots", "My hosted bots"),
    ("add", "Create a new bot"),
    ("plan", "My plan, RAM & CPU quota"),
    ("redeem", "Redeem or request a key"),
    ("support", "Contact support"),
    ("ping", "Check bot latency"),
    ("cancel", "Cancel current prompt"),
]

ADMIN_COMMANDS = [
    ("admin", "Admin Control Center"),
    ("users", "Manage users"),
    ("keys", "Keys Studio"),
    ("approvals", "Pending bot approvals"),
    ("requests", "Pending key requests"),
    ("allbots", "All users' bots"),
    ("pbbackups", "Per-bot preserved backups"),
    ("broadcast", "Send announcement"),
    ("forcejoin", "Force-join channels"),
    ("backup", "Host backup"),
    ("stats", "Live server stats"),
]

OWNER_COMMANDS = [
    ("cmd", "Owner shell command"),
]


async def sync_bot_commands(bot):
    """Apply simple '/' menu for normal users, full menu for admins, +/cmd for owner."""
    try:
        await bot.delete_my_commands()
        await bot.set_my_commands([BotCommand(c, d) for c, d in USER_COMMANDS])
        admin_set = set(STORE.admins) | ({STORE.owner_id} if STORE.owner_id else set())
        for uid in admin_set:
            cmds = list(USER_COMMANDS) + list(ADMIN_COMMANDS)
            if uid == STORE.owner_id:
                cmds += list(OWNER_COMMANDS)
            await bot.set_my_commands([BotCommand(c, d) for c, d in cmds], scope=BotCommandScopeChat(chat_id=uid))
    except Exception as e:
        log.warning("Could not sync scoped commands: %s", e)


@require_user
async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = get_actor(update)
    _clear_ui_state(context, user.user_id)
    await clear_legacy_kb_once(update.get_bot(), update.effective_chat.id, context)
    loader = await animate_load(
        update,
        "Booting Host Manager v4...",
        frames=[("◔", "▰▱▱▱▱", "20%"), ("◑", "▰▰▰▱▱", "60%"), ("✦", "▰▰▰▰▰", "100%")],
        delay=0.22,
    )
    if loader and await safe_edit_strict(loader, render_menu(user), main_menu_kb(user)):
        return
    await safe_send(update.get_bot(), update.effective_chat.id, render_menu(user), main_menu_kb(user))


@require_admin
async def cmd_admin(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = get_actor(update)
    _clear_ui_state(context, user.user_id)
    await clear_legacy_kb_once(update.get_bot(), update.effective_chat.id, context)
    loader = await animate_load(
        update,
        "Opening Admin Center...",
        frames=[("◔", "▰▱▱▱▱", "25%"), ("◑", "▰▰▰▱▱", "70%"), ("✦", "▰▰▰▰▰", "100%")],
        delay=0.22,
    )
    if loader and await safe_edit_strict(loader, render_admin_home(), admin_home_kb(user)):
        return
    await safe_send(update.get_bot(), update.effective_chat.id, render_admin_home(), admin_home_kb(user))


@require_user
async def cmd_bots(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = get_actor(update)
    sts = PM.list_status(owner_id=None if user.is_admin else user.user_id)
    txt, page, tp = render_bots(sts, 0, "𝐀𝐋𝐋 𝐁𝐎𝐓𝐒" if user.is_admin else "𝐌𝐘 𝐁𝐎𝐓𝐒", show_owner=user.is_admin)
    await safe_send(update.get_bot(), update.effective_chat.id, txt, bots_kb(sts, page, tp, origin="m:list", admin_view=False))


@require_user
async def cmd_add(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = get_actor(update)
    if not user.has_access():
        return await safe_send(update.get_bot(), update.effective_chat.id, "❌ No active plan. Tap <b>Redeem Key</b> or <b>Request Key</b>.", redeem_kb(user))
    ok, msg = STORE.check_slot(user)
    if not ok:
        return await safe_send(update.get_bot(), update.effective_chat.id, f"❌ {esc(msg)}", back_menu_kb())
    free = STORE.ram_remaining(user)
    if free is not None and free < MIN_BOT_RAM_MB:
        return await safe_send(update.get_bot(), update.effective_chat.id, f"❌ Only {max(0, free)} MB RAM left (need at least {MIN_BOT_RAM_MB} MB).", back_menu_kb())
    free_cpu = STORE.cpu_remaining(user)
    if free_cpu is not None and free_cpu < MIN_BOT_CPU:
        return await safe_send(update.get_bot(), update.effective_chat.id, f"❌ Only {max(0, free_cpu)}% CPU left (need at least {MIN_BOT_CPU}%).", back_menu_kb())
    _clear_ui_state(context, user.user_id)
    context.user_data["ui_state"] = "add_name"
    context.user_data["add"] = {
        "owner_id": user.user_id, "auto": True,
        "ram_mb": free or DEFAULT_BOT_RAM_MB, "cpu_pct": free_cpu or DEFAULT_BOT_CPU, "env": {},
    }
    await safe_send(
        update.get_bot(), update.effective_chat.id,
        f"➕ <b>𝐀𝐃𝐃 𝐁𝐎𝐓 (𝟏/𝟔)</b>\n<code>{LINE}</code>\n\nSend a unique <b>bot name</b> (letters, numbers, <code>_</code> or <code>-</code>, max 20 chars):",
        KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]]),
    )


@require_user
async def cmd_plan(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = get_actor(update)
    await safe_send(update.get_bot(), update.effective_chat.id, render_plan(user), plan_kb(user))


@require_user
async def cmd_redeem(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = get_actor(update)
    if context.args:
        return await redeem_key_value(update.message, context, user, " ".join(context.args))
    context.user_data["ui_state"] = "redeem"
    await safe_send(update.get_bot(), update.effective_chat.id, render_redeem(user), redeem_kb(user))


@require_user
async def cmd_support(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await safe_send(update.get_bot(), update.effective_chat.id, render_support(), support_kb())


@require_user
async def cmd_ping(update: Update, context: ContextTypes.DEFAULT_TYPE):
    t0 = time.perf_counter()
    m = await safe_send(update.get_bot(), update.effective_chat.id, "🏓 Pinging...")
    dt = (time.perf_counter() - t0) * 1000
    await safe_edit_strict(m, f"🏓 <b>𝐏𝐎𝐍𝐆</b>\n<code>{THIN}</code>\n\nResponse latency: <b>{dt:.0f} ms</b>", back_menu_kb())


@require_admin
async def cmd_adm_shortcut(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = get_actor(update)
    cmd = (update.message.text or "").split()[0].lstrip("/").split("@")[0].lower()
    if cmd == "users":
        us = sorted(STORE.users.values(), key=lambda x: (not x.is_admin, x.user_id))[:8]
        rows = [[btn(f"{'👑' if u.is_admin else ('🚫' if u.is_banned else ('✅' if u.has_access() else '⚪'))} {u.user_id}", f"adm:u:{u.user_id}", "primary")] for u in us]
        rows.append([btn("🔎 𝗙𝗶𝗻𝗱 𝗯𝘆 𝗜𝗗", "adm:ufind", "success"), btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")])
        return await safe_send(update.get_bot(), update.effective_chat.id, f"{E('users', '👥')} <b>𝐔𝐒𝐄𝐑𝐒 ({len(STORE.users)})</b>", KB(rows))
    if cmd == "keys":
        return await safe_send(update.get_bot(), update.effective_chat.id, f"{E('key', '🔑')} <b>𝐊𝐄𝐘𝐒 𝐒𝐓𝐔𝐃𝐈𝐎</b>", KB([[btn("🟢 𝗨𝗻𝘂𝘀𝗲𝗱", "adm:keys:unused:0", "success"), btn("➕ 𝗚𝗲𝗻𝗲𝗿𝗮𝘁𝗲", "adm:kgen", "primary")], [btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]]))
    if cmd == "approvals":
        txt, kb = render_admin_bot_approvals(0)
        return await safe_send(update.get_bot(), update.effective_chat.id, txt, kb)
    if cmd == "pbbackups":
        txt, kb = render_per_bot_backups(0)
        return await safe_send(update.get_bot(), update.effective_chat.id, txt, kb)
    if cmd == "requests":
        txt, kb = render_admin_requests()
        return await safe_send(update.get_bot(), update.effective_chat.id, txt, kb)
    if cmd == "allbots":
        sts = PM.list_status(owner_id=None)
        txt, page, tp = render_bots(sts, 0, "𝐀𝐋𝐋 𝐔𝐒𝐄𝐑𝐒' 𝐁𝐎𝐓𝐒", show_owner=True)
        return await safe_send(update.get_bot(), update.effective_chat.id, txt, bots_kb(sts, page, tp, origin="adm:allbots", admin_view=True))
    if cmd == "broadcast":
        context.user_data["ui_state"] = "adm_bc"
        return await safe_send(update.get_bot(), update.effective_chat.id, f"{E('bell', '📢')} <b>𝐁𝐑𝐎𝐀𝐃𝐂𝐀𝐒𝐓</b>\n<code>{LINE}</code>\n\nSend the message to broadcast to all active users:", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:home", "danger")]]))
    if cmd == "forcejoin":
        txt, kb = render_channels_admin()
        return await safe_send(update.get_bot(), update.effective_chat.id, txt, kb)
    if cmd == "backup":
        return await safe_send(update.get_bot(), update.effective_chat.id, f"{E('backup', '🗄')} <b>𝐇𝐎𝐒𝐓 𝐁𝐀𝐂𝐊𝐔𝐏</b>\n<code>{LINE}</code>", KB([[btn("📦 𝗖𝗼𝗻𝗳𝗶𝗴 & 𝗟𝗼𝗴𝘀", "adm:bk:cfg", "success")], [btn("🗂 𝗙𝘂𝗹𝗹 Backup", "adm:bk:full", "primary")], [btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]]))
    if cmd == "stats":
        mem = read_meminfo()
        ram_txt = "—"
        if "MemTotal" in mem and "MemAvailable" in mem:
            tot, av = mem["MemTotal"], mem["MemAvailable"]
            used = max(0, tot - av)
            ram_txt = f"{used/1024:.0f}/{tot/1024:.0f} MB\n<code>{progress_bar(used, tot, 12)}</code>"
        cores = host_cpu_count()
        live_cpu = PM.total_live_cpu()
        cpu_txt = f"{live_cpu:.1f}% / {cores * 100}% ({cores} core{'s' if cores != 1 else ''})\n<code>{progress_bar(live_cpu, cores * 100.0, 12)}</code>"
        sts = PM.list_status(owner_id=None)
        return await safe_send(
            update.get_bot(), update.effective_chat.id,
            f"{E('chart', '📈')} <b>𝐒𝐄𝐑𝐕𝐄𝐑 𝐒𝐓𝐀𝐓𝐒</b>\n<code>{LINE}</code>\n\n"
            f"<blockquote>▸ CPU  : {cpu_txt}\n▸ RAM  : {ram_txt}\n▸ Bots : <b>{sum(1 for s in sts if s['running'])}/{len(sts)}</b></blockquote>",
            KB([[btn("🔄 𝗥𝗲𝗳𝗿𝗲𝘀𝗵", "adm:stats", "success"), btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]]),
        )
    if cmd == "cmd":
        if user.user_id != STORE.owner_id:
            return await safe_send(update.get_bot(), update.effective_chat.id, "⛔ Owner only.", back_menu_kb())
        context.user_data["ui_state"] = "adm_cmd"
        return await safe_send(update.get_bot(), update.effective_chat.id, f"{E('terminal', '🖥')} <b>𝐎𝐖𝐍𝐄𝐑 𝐒𝐇𝐄𝐋𝐋</b>\n<code>{THIN}</code>\n\nSend the shell command to run (confirmation required):", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:home", "danger")]]))


@require_user
async def cmd_cancel(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = get_actor(update)
    _clear_ui_state(context, user.user_id)
    await safe_send(update.get_bot(), update.effective_chat.id, "❌ Cancelled.", main_menu_kb(user))


# =========================================================
# CALLBACK ROUTERS
# =========================================================
async def on_verify_join(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    user = get_actor(update)
    if not q or not user:
        return
    if user.is_banned:
        return await q.answer("⛔ Your account is banned.", show_alert=True)
    JOIN.forget(user.user_id)
    missing = await JOIN.missing(context.bot, user.user_id, force=True)
    if missing:
        await q.answer("❌ Join all required channels first.", show_alert=True)
        text, kb = join_prompt(missing)
        return await safe_edit(q, text, kb)
    await q.answer("✅ Verified!")
    await safe_edit(q, f"✅ <b>Verified!</b>\n\n{render_menu(user)}", main_menu_kb(user))


async def _show_bots(q, user: User, note: str = "", page: int = 0, title: Optional[str] = None, origin: str = "m:list", admin_view: bool = False):
    sts = PM.list_status(owner_id=None if admin_view or user.is_admin else user.user_id)
    txt, page, tp = render_bots(sts, page, title or ("𝐀𝐋𝐋 𝐁𝐎𝐓𝐒" if (admin_view or user.is_admin) else "𝐌𝐘 𝐁𝐎𝐓𝐒"), show_owner=(admin_view or user.is_admin))
    prefix = f"{esc(note)}\n\n" if note else ""
    await safe_edit(q, prefix + txt, bots_kb(sts, page, tp, origin=origin, admin_view=admin_view))


async def handle_files_cb(update: Update, context: ContextTypes.DEFAULT_TYPE, q, user: User, data: str):
    parts = data.split(":")
    if len(parts) < 3:
        return await safe_edit(q, "Unknown action.", back_menu_kb())
    action, name = parts[1], parts[2]
    entry = owned_bot(user, name)
    if not entry:
        return await safe_edit(q, "❌ Bot not found.", back_menu_kb())
    if action == "ls":
        page = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0
        return await show_files(q, user, entry, page, edit=True)
    if action == "up":
        if not user.has_access():
            return await safe_edit(q, "❌ No active plan.", KB([[btn("🔑 𝗥𝗲𝗱𝗲𝗲𝗺 𝗞𝗲𝘆", "m:redeem", "success")]]))
        return await begin_upload_session(update, context, user, entry)
    if action == "skip":
        context.user_data.pop("upload", None)
        _cancel_status_task(user.user_id)
        s = PM.get_status(name)
        if s:
            return await safe_edit(q, render_info(s, "⏭ File upload skipped. You can upload anytime via Upload."), info_kb(s, viewer=user))
        return await safe_edit(q, render_menu(user), main_menu_kb(user))
    if action == "done":
        sess = context.user_data.pop("upload", None)
        _cancel_status_task(user.user_id)
        if not sess:
            sess = {"bot": name, "added": [], "replaced": [], "skipped": []}
        if (sess.get("added") or sess.get("replaced")) and entry:
            await asyncio.to_thread(create_per_bot_backup, entry, "upload_session")
        text, kb = render_upload_status(sess, final=True)
        return await safe_edit(q, text, kb)
    if action in ("bz", "bt"):
        fmt = "zip" if action == "bz" else "tar.gz"
        m = await safe_send(q.message.get_bot(), q.message.chat_id, f"◔ Creating {fmt} backup of <b>{esc(name)}</b>...")
        ok, msg = await send_bot_backup(context, q.message.chat_id, user, [entry], fmt, name)
        return await safe_edit(m, ("✅ " if ok else "❌ ") + esc(msg))

    if len(parts) < 5 or not parts[3].isdigit():
        return await safe_edit(q, "Unknown action.", back_menu_kb())
    idx, tag = int(parts[3]), parts[4]
    page = idx // FILES_PER_PAGE
    path, rel, err = await resolve_file(entry, idx, tag)
    if path is None:
        return await safe_edit(q, f"❌ {esc(err)}", KB([[btn("📁 𝗙𝗶𝗹𝗲𝘀", f"f:ls:{name}:0", "primary")]]))
    if action == "o":
        st = path.stat()
        return await safe_edit(
            q,
            f"📄 <b>{esc(name)}</b> / <code>{esc(rel)}</code>\n<code>{THIN}</code>\n▸ Size: <b>{fmt_bytes(st.st_size)}</b>\n▸ Modified: <i>{fmt_ts(st.st_mtime)}</i>",
            file_detail_kb(name, idx, tag, page, viewable=is_text_name(path.name)),
        )
    if action == "v":
        text, trunc = await asyncio.to_thread(read_text_preview, path)
        kb = KB([[btn("⬇️ 𝗗𝗼𝘄𝗻𝗹𝗼𝗮𝗱", f"f:g:{name}:{idx}:{tag}", "success"), btn("⬅️ 𝗕𝗮𝗰𝗸", f"f:o:{name}:{idx}:{tag}", "primary")]])
        if text is None:
            return await safe_edit(q, "ℹ️ Binary file. Tap Download instead.", kb)
        return await safe_edit(q, f"📄 <b>{esc(rel)}</b>\n<pre>{esc_pre(text)}</pre>" + ("\n<i>Truncated preview.</i>" if trunc else ""), kb)
    if action == "g":
        ok, e = await send_path_as_document(context, q.message.chat_id, path, path.name, caption=f"{name}/{rel}")
        if not ok:
            await safe_send(q.message.get_bot(), q.message.chat_id, f"❌ {esc(e)}")
        return
    if action == "d":
        return await safe_edit(q, f"🗑 Delete <code>{esc(rel)}</code>?", KB([[btn("✅ 𝗗𝗲𝗹𝗲𝘁𝗲", f"f:dok:{name}:{idx}:{tag}", "danger"), btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"f:o:{name}:{idx}:{tag}", "primary")]]))
    if action == "dok":
        path.unlink(missing_ok=True)
        return await show_files(q, user, entry, page, edit=True)


async def handle_admin_cb(update: Update, context: ContextTypes.DEFAULT_TYPE, q, user: User, data: str):
    if not user.is_admin:
        return await q.answer("⛔ Admin access required.", show_alert=True)
    parts = data.split(":")
    action = parts[1]
    ud = context.user_data

    if action == "home":
        _clear_ui_state(context, user.user_id, keep_upload=True)
        return await safe_edit(q, render_admin_home(), admin_home_kb(user))

    if action == "users":
        page = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
        us = sorted(STORE.users.values(), key=lambda x: (not x.is_admin, x.user_id))
        per = 8
        tp = max(1, (len(us) + per - 1) // per)
        page = max(0, min(page, tp - 1))
        chunk = us[page * per:(page + 1) * per]
        rows: List[List[InlineKeyboardButton]] = []
        for u in chunk:
            ic = "👑" if u.is_admin else ("🚫" if u.is_banned else ("✅" if u.has_access() else "⚪"))
            nb, _ = STORE.usage(u.user_id)
            lbl = f"{ic} {u.user_id} {('@' + u.username[:10]) if u.username else ''} ({nb}b)"
            rows.append([btn(lbl, f"adm:u:{u.user_id}", "primary")])
        nav = []
        if page > 0:
            nav.append(btn("⬅️ 𝗣𝗿𝗲𝘃", f"adm:users:{page - 1}", "primary"))
        if page < tp - 1:
            nav.append(btn("𝗡𝗲𝘅𝘁 ➡️", f"adm:users:{page + 1}", "primary"))
        if nav:
            rows.append(nav)
        rows.append([btn("🔎 𝗙𝗶𝗻𝗱 𝗯𝘆 𝗜𝗗", "adm:ufind", "success"), btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")])
        return await safe_edit(q, f"{E('users', '👥')} <b>𝐔𝐒𝐄𝐑𝐒 ({len(us)})</b>  •  Page {page + 1}/{tp}\n<code>{LINE}</code>\n\nTap any user to manage plan, quota, ban & bots:", KB(rows))

    if action == "ufind":
        ud["ui_state"] = "adm_finduser"
        return await safe_edit(q, "🔎 Send the numeric <b>User ID</b> to inspect:", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:users:0", "danger")]]))

    if action == "u":
        tgt = STORE.get_or_create(int(parts[2]))
        return await safe_edit(q, render_user_detail(tgt), user_detail_kb(user, tgt))

    if action == "ugrant":
        uid = int(parts[2])
        return await safe_edit(
            q,
            f"🎁 <b>𝐆𝐑𝐀𝐍𝐓 / 𝐄𝐗𝐓𝐄𝐍𝐃 𝐏𝐋𝐀𝐍</b> • <code>{uid}</code>\n<code>{THIN}</code>\n\nPick a preset or send custom values:",
            KB([
                [btn("⚡ 7d • 1b • 256MB • 50%", f"adm:ugr:{uid}:7:1:256:50", "success")],
                [btn("🔥 30d • 2b • 512MB • 100%", f"adm:ugr:{uid}:30:2:512:100", "success")],
                [btn("💎 30d • 5b • 1024MB • 200%", f"adm:ugr:{uid}:30:5:1024:200", "primary")],
                [btn("✏️ 𝗖𝘂𝘀𝘁𝗼𝗺", f"adm:ugrc:{uid}", "primary"), btn("⬅️ 𝗕𝗮𝗰𝗸", f"adm:u:{uid}", "primary")],
            ]),
        )
    if action == "ugr":
        uid, days, nb, ram = int(parts[2]), int(parts[3]), int(parts[4]), int(parts[5])
        cpu = int(parts[6]) if len(parts) > 6 and parts[6].isdigit() else DEFAULT_BOT_CPU
        tgt = STORE.get_or_create(uid)
        base = max(time.time(), float(tgt.expires_at or 0))
        tgt.expires_at = base + days * 86400
        tgt.max_bots = nb
        tgt.max_ram_mb = ram
        tgt.max_cpu = cpu
        tgt.plan_name = f"Admin-{days}d"
        STORE.save()
        return await safe_edit(q, f"✅ Plan granted!\n\n{render_user_detail(tgt)}", user_detail_kb(user, tgt))
    if action == "ugrc":
        ud["ui_state"] = "adm_ugrant_custom"
        ud["ui_data"] = {"uid": int(parts[2])}
        return await safe_edit(q, "✏️ Send: <code>DAYS BOTS RAM_MB CPU_PCT</code>\nExample: <code>30 2 512 100</code>", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"adm:u:{parts[2]}", "danger")]]))
    if action == "uquota":
        ud["ui_state"] = "adm_uquota_custom"
        ud["ui_data"] = {"uid": int(parts[2])}
        return await safe_edit(q, "📊 Send: <code>BOTS RAM_MB CPU_PCT [DAYS]</code>\nExample: <code>3 1024 150</code>", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"adm:u:{parts[2]}", "danger")]]))
    if action == "urevoke":
        uid = int(parts[2])
        tgt = STORE.users.get(uid)
        if not tgt:
            return await q.answer("User not found.", show_alert=True)
        if not tgt.is_admin:
            tgt.expires_at = time.time() - 1
            tgt.plan_name = "revoked"
            STORE.save()
            for b in [b for b in STORE.bots.values() if b.owner_id == uid]:
                await PM.stop(b.name, by="revoke", manual=True)
        return await safe_edit(q, f"❌ Plan revoked.\n\n{render_user_detail(tgt)}", user_detail_kb(user, tgt))
    if action == "uban":
        uid = int(parts[2])
        tgt = STORE.users.get(uid)
        if not tgt:
            return await q.answer("User not found.", show_alert=True)
        if not tgt.is_admin:
            tgt.is_banned = not tgt.is_banned
            STORE.save()
            if tgt.is_banned:
                for b in [b for b in STORE.bots.values() if b.owner_id == uid]:
                    await PM.stop(b.name, by="ban", manual=True)
        return await safe_edit(q, render_user_detail(tgt), user_detail_kb(user, tgt))
    if action == "ustop":
        uid = int(parts[2])
        cnt = 0
        for b in [b for b in STORE.bots.values() if b.owner_id == uid]:
            ok, _ = await PM.stop(b.name, by="admin", manual=True)
            cnt += 1 if ok else 0
        tgt = STORE.get_or_create(uid)
        return await safe_edit(q, f"⏹ Stopped {cnt} bot(s).\n\n{render_user_detail(tgt)}", user_detail_kb(user, tgt))
    if action == "ubots":
        uid = int(parts[2])
        page = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0
        sts = PM.list_status(owner_id=uid)
        txt, page, tp = render_bots(sts, page, f"𝐁𝐎𝐓𝐒 • {uid}", show_owner=False)
        return await safe_edit(q, txt, bots_kb(sts, page, tp, origin=f"adm:ubots:{uid}", admin_view=True))
    if action == "uadmtog":
        uid = int(parts[2])
        if uid == STORE.owner_id:
            return await q.answer("Cannot modify owner.", show_alert=True)
        tgt = STORE.get_or_create(uid)
        if tgt.is_admin:
            if user.user_id != STORE.owner_id:
                return await q.answer("Only Owner can remove admins.", show_alert=True)
            if uid in STORE.admins:
                STORE.admins.remove(uid)
            tgt.is_admin = False
            tgt.max_bots = 0
            tgt.max_ram_mb = 0
            tgt.max_cpu = 0
            tgt.expires_at = None
            tgt.plan_name = "none"
        else:
            if uid not in STORE.admins:
                STORE.admins.append(uid)
            tgt.is_admin = True
            tgt.is_banned = False
            tgt.plan_name = "admin"
        STORE.save()
        await sync_bot_commands(context.bot)
        return await safe_edit(q, render_user_detail(tgt), user_detail_kb(user, tgt))

    # ── Key Requests Queue & Support Settings ──
    if action == "reqs":
        txt, kb = render_admin_requests()
        return await safe_edit(q, txt, kb)

    if action == "reqact":
        rid, op = parts[2], parts[3]
        req = STORE.get_key_request(rid)
        if not req or req.get("status") != "pending":
            await q.answer("Request already handled.", show_alert=True)
            txt, kb = render_admin_requests()
            return await safe_edit(q, txt, kb)
        tgt = STORE.get_or_create(int(req["user_id"]))
        if op == "g7" or op == "g30":
            days, nb, ram, cpu = (7, 1, 256, 50) if op == "g7" else (30, 2, 512, 100)
            base = max(time.time(), float(tgt.expires_at or 0))
            tgt.expires_at = base + days * 86400
            tgt.max_bots = max(tgt.max_bots, nb)
            tgt.max_ram_mb = max(tgt.max_ram_mb, ram)
            tgt.max_cpu = max(tgt.max_cpu, cpu)
            tgt.plan_name = f"Approved-{days}d"
            STORE.resolve_key_request(rid, f"granted_{days}d", user.user_id)
            try:
                await safe_send(
                    context.bot, tgt.user_id,
                    f"🎉 <b>Key Request #{rid} Approved!</b>\n<code>{THIN}</code>\n\nActivated: <b>{days}d • {tgt.max_bots} bot(s) • {tgt.max_ram_mb} MB RAM • {tgt.max_cpu}% CPU</b>\nTap below to start hosting!",
                    main_menu_kb(tgt),
                )
            except TelegramError:
                pass
            await q.answer(f"Granted {days}d to {tgt.user_id}!")
        elif op == "key":
            code = gen_key_code()
            while code in STORE.keys:
                code = gen_key_code()
            STORE.keys[code] = {
                "days": 30, "max_bots": 2, "max_ram_mb": 512, "max_cpu": 100,
                "created_by": user.user_id, "created_at": time.time(),
                "used_by": None, "used_at": None, "revoked": False,
            }
            STORE.resolve_key_request(rid, "sent_key", user.user_id)
            try:
                await safe_send(
                    context.bot, tgt.user_id,
                    f"🔑 <b>Your Plan Key (#{rid})</b>\n<code>{THIN}</code>\n\n<code>{code}</code>\n\n30d • 2 bot(s) • 512 MB RAM • 100% CPU\nTap <b>Redeem Key</b> to activate!",
                    KB([[btn("🔑 𝗥𝗲𝗱𝗲𝗲𝗺 𝗡𝗼𝘄", "m:redeem", "success")], [btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")]]),
                )
            except TelegramError:
                pass
            await q.answer(f"Sent key {code}!")
        elif op == "no":
            STORE.resolve_key_request(rid, "declined", user.user_id)
            try:
                await safe_send(context.bot, tgt.user_id, f"ℹ️ Your key request <b>#{rid}</b> was declined.", back_menu_kb())
            except TelegramError:
                pass
            await q.answer("Request declined.")
        txt, kb = render_admin_requests()
        return await safe_edit(q, txt, kb)

    if action == "supportcfg":
        txt, kb = render_support_settings()
        return await safe_edit(q, txt, kb)
    if action == "reqtog":
        STORE.key_requests_enabled = not STORE.key_requests_enabled
        STORE.save()
        txt, kb = render_support_settings()
        return await safe_edit(q, txt, kb)
    if action == "setsup":
        ud["ui_state"] = "adm_setsupport"
        return await safe_edit(q, "🆘 Send the <b>Support</b> <code>@username</code> or <code>https://t.me/...</code> link:", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:supportcfg", "danger")]]))
    if action == "clrsup":
        STORE.support_url = ""
        STORE.save()
        txt, kb = render_support_settings()
        return await safe_edit(q, txt, kb)
    if action == "setreqlink":
        ud["ui_state"] = "adm_setreqlink"
        return await safe_edit(q, "💬 Send the <b>Request Key contact</b> <code>@username</code> or <code>https://t.me/...</code> link:", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:supportcfg", "danger")]]))
    if action == "clrreqlink":
        STORE.request_contact_url = ""
        STORE.save()
        txt, kb = render_support_settings()
        return await safe_edit(q, txt, kb)

    # ── Keys Studio ──
    if action == "keys":
        flt = parts[2] if len(parts) > 2 else "unused"
        page = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0
        all_k = list(STORE.keys.items())[::-1]
        if flt == "unused":
            items = [(c, k) for c, k in all_k if not k.get("revoked") and not k.get("used_by")]
        elif flt == "used":
            items = [(c, k) for c, k in all_k if k.get("used_by")]
        elif flt == "revoked":
            items = [(c, k) for c, k in all_k if k.get("revoked")]
        else:
            items = all_k
        per = 6
        tp = max(1, (len(items) + per - 1) // per)
        page = max(0, min(page, tp - 1))
        chunk = items[page * per:(page + 1) * per]
        lines = [f"{E('key', '🔑')} <b>𝐊𝐄𝐘𝐒 𝐒𝐓𝐔𝐃𝐈𝐎 • {flt.upper()} ({len(items)})</b>", f"<code>{LINE}</code>", ""]
        rows: List[List[InlineKeyboardButton]] = [
            [
                btn("🟢 𝗨𝗻𝘂𝘀𝗲𝗱", "adm:keys:unused:0", "success" if flt == "unused" else "primary"),
                btn("✅ 𝗨𝘀𝗲𝗱", "adm:keys:used:0", "success" if flt == "used" else "primary"),
                btn("❌ 𝗥𝗲𝘃𝗼𝗸𝗲𝗱", "adm:keys:revoked:0", "danger" if flt == "revoked" else "primary"),
            ]
        ]
        if not chunk:
            lines.append("<i>No keys in this category yet.</i>")
        for code, k in chunk:
            st = "❌" if k.get("revoked") else ("✅" if k.get("used_by") else "🟢")
            lines.append(f"{st} <code>{code}</code> — {k.get('days')}d · {k.get('max_bots')}b · {k.get('max_ram_mb')}MB · {k.get('max_cpu', DEFAULT_BOT_CPU)}%")
            if not k.get("revoked") and not k.get("used_by"):
                rows.append([btn(f"🗑 𝗥𝗲𝘃𝗼𝗸𝗲 {code}", f"adm:krev:{code}:{flt}:{page}", "danger")])
        nav = []
        if page > 0:
            nav.append(btn("⬅️ 𝗣𝗿𝗲𝘃", f"adm:keys:{flt}:{page - 1}", "primary"))
        if page < tp - 1:
            nav.append(btn("𝗡𝗲𝘅𝘁 ➡️", f"adm:keys:{flt}:{page + 1}", "primary"))
        if nav:
            rows.append(nav)
        rows.append([btn("➕ 𝗚𝗲𝗻𝗲𝗿𝗮𝘁𝗲 𝗞𝗲𝘆𝘀", "adm:kgen", "success"), btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")])
        return await safe_edit(q, "\n".join(lines), KB(rows))

    if action == "kgen":
        return await safe_edit(
            q,
            f"{E('key', '🔑')} <b>𝐆𝐄𝐍𝐄𝐑𝐀𝐓𝐄 𝐏𝐋𝐀𝐍 𝐊𝐄𝐘</b>\n<code>{LINE}</code>\n\nChoose a 1-tap preset or create custom keys:",
            KB([
                [btn("⚡ 7d • 1b • 256MB • 50% (x1)", "adm:knew:7:1:256:50:1", "success")],
                [btn("🔥 30d • 2b • 512MB • 100% (x1)", "adm:knew:30:2:512:100:1", "success")],
                [btn("💎 30d • 5b • 1024MB • 200% (x1)", "adm:knew:30:5:1024:200:1", "primary")],
                [btn("📦 30d • 2b • 512MB • 100% (x5)", "adm:knew:30:2:512:100:5", "primary")],
                [btn("✏️ 𝗖𝘂𝘀𝘁𝗼𝗺 𝗞𝗲𝘆(𝘀)", "adm:knewc", "primary"), btn("⬅️ 𝗞𝗲𝘆𝘀", "adm:keys:unused:0", "primary")],
            ]),
        )
    if action == "knew":
        days, nb, ram = int(parts[2]), int(parts[3]), int(parts[4])
        if len(parts) >= 7:
            cpu, cnt = int(parts[5]), int(parts[6])
        else:
            cpu, cnt = DEFAULT_BOT_CPU, int(parts[5])
        return await _create_and_send_keys(q, user.user_id, days, nb, ram, cnt, max_cpu=cpu)
    if action == "knewc":
        ud["ui_state"] = "adm_keygen_custom"
        return await safe_edit(q, "✏️ Send: <code>DAYS BOTS RAM_MB CPU_PCT [COUNT]</code>\nExample: <code>30 2 512 100 5</code>", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:keys:unused:0", "danger")]]))
    if action == "krev":
        code, flt, page = parts[2], parts[3], parts[4]
        if code in STORE.keys:
            STORE.keys[code]["revoked"] = True
            STORE.save()
        return await handle_admin_cb(update, context, q, user, f"adm:keys:{flt}:{page}")

    # ── All Bots & Bulk Controls ──
    if action == "allbots":
        page = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
        return await _show_bots(q, user, page=page, title="𝐀𝐋𝐋 𝐔𝐒𝐄𝐑𝐒' 𝐁𝐎𝐓𝐒", origin="adm:allbots", admin_view=True)
    if action == "stopall":
        return await safe_edit(q, "⚠️ <b>Stop ALL running bots across all users?</b>", KB([[btn("⏹ 𝗬𝗲𝘀, 𝗦𝘁𝗼𝗽 𝗔𝗹𝗹", "adm:stopallok", "danger"), btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:allbots:0", "primary")]]))
    if action == "stopallok":
        await animate_load(q, "Stopping all bots...", delay=0.14)
        names = [s["name"] for s in PM.list_status() if s["running"]]
        for n in names:
            await PM.stop(n, by="admin-stopall", manual=True)
        return await _show_bots(q, user, f"⏹ Stopped {len(names)} bot(s).", 0, "𝐀𝐋𝐋 𝐔𝐒𝐄𝐑𝐒' 𝐁𝐎𝐓𝐒", "adm:allbots", True)
    if action == "clearlogs":
        cnt = PM.clear_logs(None)
        return await q.answer(f"Cleared {cnt} log file(s)!", show_alert=True)

    # ── Broadcast ──
    if action == "bc":
        ud["ui_state"] = "adm_bc"
        return await safe_edit(q, f"{E('bell', '📢')} <b>𝐁𝐑𝐎𝐀𝐃𝐂𝐀𝐒𝐓</b>\n<code>{LINE}</code>\n\nSend the message to broadcast to all active users (text, photo, video, or document):", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:home", "danger")]]))
    if action == "bcsend":
        bc = ud.pop("bc_draft", None)
        if not bc:
            return await safe_edit(q, render_admin_home(), admin_home_kb(user))
        await animate_load(q, "Launching broadcast...", [("◔", "▰▱▱▱▱", "40%"), ("✦", "▰▰▰▰▰", "100%")], delay=0.16)
        asyncio.create_task(do_broadcast(context.bot, q.message.chat_id, bc[0], bc[1]))
        return await safe_edit(q, "📢 <b>Broadcast started!</b> Delivery report will arrive shortly.", KB([[btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]]))

    # ── Force Join ──
    if action == "fj":
        txt, kb = render_channels_admin()
        return await safe_edit(q, txt, kb)
    if action == "fjtog":
        if not STORE.force_join_enabled and not STORE.force_channels:
            return await q.answer("Add a channel first!", show_alert=True)
        STORE.force_join_enabled = not STORE.force_join_enabled
        STORE.save()
        JOIN.forget()
        txt, kb = render_channels_admin()
        return await safe_edit(q, txt, kb)
    if action == "fjadd":
        ud["ui_state"] = "adm_fjadd"
        return await safe_edit(
            q,
            f"➕ <b>𝐀𝐃𝐃 𝐑𝐄𝐐𝐔𝐈𝐑𝐄𝐃 𝐂𝐇𝐀𝐍𝐍𝐄𝐋</b>\n<code>{THIN}</code>\n\nSend <code>@channel [invite_link]</code>, numeric <code>-100…</code> ID, or <b>forward any post</b> from that channel.\n\n<i>Make sure this bot is an Admin there!</i>",
            KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:fj", "danger")]]),
        )
    if action == "fjdel":
        idx = int(parts[2])
        if 0 <= idx < len(STORE.force_channels):
            STORE.force_channels.pop(idx)
            if not STORE.force_channels:
                STORE.force_join_enabled = False
            STORE.save()
            JOIN.forget()
        txt, kb = render_channels_admin()
        return await safe_edit(q, txt, kb)

    # ── Bot Approvals Queue ──
    if action == "approvals":
        page = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
        txt, kb = render_admin_bot_approvals(page)
        return await safe_edit(q, txt, kb)

    if action == "apact":
        if len(parts) < 4:
            await q.answer("Invalid approval action.", show_alert=True)
            return
        aid, op = parts[2], parts[3]
        req = STORE.get_bot_approval(aid)
        if not req or req.get("status") != "pending":
            await q.answer("Approval request already handled.", show_alert=True)
            txt, kb = render_admin_bot_approvals(0)
            return await safe_edit(q, txt, kb)
        bname = str(req.get("bot_name") or "")
        entry = STORE.bots.get(bname)
        if not entry:
            STORE.resolve_bot_approval(aid, "deleted", user.user_id)
            await q.answer("Bot no longer exists.", show_alert=True)
            txt, kb = render_admin_bot_approvals(0)
            return await safe_edit(q, txt, kb)
        owner_id = int(entry.owner_id)
        if op in ("as", "ok"):
            entry.approval_status = "approved"
            STORE.resolve_bot_approval(aid, "approved", user.user_id)
            start_note = ""
            if op == "as":
                ok_s, msg_s = await PM.start(bname, by=f"admin-approve:{user.user_id}")
                start_note = f"\n▸ Start   : {'✅ ' if ok_s else '⚠️ '}{esc(msg_s)}"
                toast = f"Approved & started {bname}!" if ok_s else f"Approved (start failed: {msg_s[:40]})"
            else:
                toast = f"Approved {bname}!"
            try:
                user_kb = KB([
                    [btn("▶️ 𝗦𝘁𝗮𝗿𝘁", f"i:start:{bname}", "success"), btn("ℹ️ 𝗜𝗻𝗳𝗼", f"b:info:{bname}", "primary")],
                    [btn("📋 𝗠𝘆 𝗕𝗼𝘁𝘀", "m:list:0", "primary")],
                ]) if op != "as" else KB([
                    [btn("ℹ️ 𝗜𝗻𝗳𝗼", f"b:info:{bname}", "primary"), btn("📋 𝗠𝘆 𝗕𝗼𝘁𝘀", "m:list:0", "primary")],
                ])
                await safe_send(
                    context.bot, owner_id,
                    f"✅ <b>Bot Approved!</b>\n<code>{THIN}</code>\n\n"
                    f"▸ Bot     : <code>{esc(bname)}</code>\n"
                    f"▸ Request : <b>#{aid}</b>{start_note}\n"
                    f"Your bot is now cleared for hosting.",
                    user_kb,
                )
            except TelegramError:
                pass
            await q.answer(toast)
        elif op == "no":
            entry.approval_status = "rejected"
            entry.auto_restart = False
            STORE.resolve_bot_approval(aid, "rejected", user.user_id)
            await PM.stop(bname, by=f"admin-reject:{user.user_id}", manual=True)
            st2 = PM._st(bname)
            st2["last_error"] = "Rejected by admin."
            STORE.save_state()
            try:
                await safe_send(
                    context.bot, owner_id,
                    f"⛔ <b>Bot Rejected</b>\n<code>{THIN}</code>\n\n"
                    f"▸ Bot     : <code>{esc(bname)}</code>\n"
                    f"▸ Request : <b>#{aid}</b>\n"
                    f"Your bot was stopped and auto-restart was disabled.",
                    back_menu_kb(),
                )
            except TelegramError:
                pass
            await q.answer(f"Rejected {bname}.")
        else:
            await q.answer("Unknown approval action.", show_alert=True)
        txt, kb = render_admin_bot_approvals(0)
        return await safe_edit(q, txt, kb)

    if action == "apbot":
        if len(parts) < 4:
            await q.answer("Invalid action.", show_alert=True)
            return
        bname, op = parts[2], parts[3]
        entry = STORE.bots.get(bname)
        if not entry:
            await q.answer("Bot not found.", show_alert=True)
            return await safe_edit(q, render_admin_home(), admin_home_kb(user))
        if op == "as":
            entry.approval_status = "approved"
            pend_r = STORE.get_pending_approval_for_bot(bname)
            if pend_r:
                STORE.resolve_bot_approval(pend_r["id"], "approved", user.user_id)
            else:
                STORE.save()
            ok_s, msg_s = await PM.start(bname, by=f"admin-approve:{user.user_id}")
            try:
                await safe_send(
                    context.bot, entry.owner_id,
                    f"✅ <b>Bot Approved!</b>\n<code>{THIN}</code>\n\n▸ Bot : <code>{esc(bname)}</code>\n▸ Start : {esc(msg_s)}",
                    KB([[btn("ℹ️ 𝗜𝗻𝗳𝗼", f"b:info:{bname}", "primary")]]),
                )
            except TelegramError:
                pass
            await q.answer(f"Approved {bname}!")
            s = PM.get_status(bname)
            return await safe_edit(q, render_info(s, ("✅ " if ok_s else "⚠️ ") + msg_s), info_kb(s, viewer=user))
        await q.answer("Unknown action.", show_alert=True)
        return

    # ── Per-Bot Preserved Backups ──
    if action == "pbbk":
        page = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
        txt, kb = render_per_bot_backups(page)
        return await safe_edit(q, txt, kb)

    if action == "pbv":
        bid = parts[2] if len(parts) > 2 else ""
        page = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0
        it = resolve_per_bot_backup(bid)
        if not it:
            txt, kb = render_per_bot_backups(page)
            return await safe_edit(q, "⚠️ Backup no longer exists.\n\n" + txt, kb)
        txt, kb = render_per_bot_backup_detail(it, page)
        return await safe_edit(q, txt, kb)

    if action == "pbdl":
        bid = parts[2] if len(parts) > 2 else ""
        page = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0
        it = resolve_per_bot_backup(bid)
        if not it:
            return await q.answer("Backup not found.", show_alert=True)
        await q.answer("Sending backup...")
        ok_d, err_d = await send_path_as_document(
            context, q.message.chat_id, it["path"], it["filename"],
            caption=f"🗄 Per-bot backup: {it['bot_name']} (owner {it['owner_id']})\n{fmt_bytes(it['size'])} · {'active' if it['active'] else 'deleted'}",
        )
        if not ok_d:
            await safe_send(context.bot, q.message.chat_id, f"❌ {esc(err_d)}")
        return

    if action == "pbdel":
        bid = parts[2] if len(parts) > 2 else ""
        page = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0
        it = resolve_per_bot_backup(bid)
        if not it:
            txt, kb = render_per_bot_backups(page)
            return await safe_edit(q, "⚠️ Backup already deleted.\n\n" + txt, kb)
        return await safe_edit(
            q,
            f"🗑 <b>Delete Preserved Backup?</b>\n<code>{THIN}</code>\n\n"
            f"▸ Bot  : <code>{esc(it['bot_name'])}</code>\n"
            f"▸ File : <code>{esc(it['filename'])}</code>\n"
            f"▸ Size : <b>{fmt_bytes(it['size'])}</b>\n\n"
            f"<i>This permanently removes the archive from <code>host_backups/per_bot/</code>.</i>",
            KB([
                [btn("✅ 𝗗𝗲𝗹𝗲𝘁𝗲 𝗔𝗿𝗰𝗵𝗶𝘃𝗲", f"adm:pbdelok:{bid}:{page}", "danger"), btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"adm:pbbk:{page}", "primary")],
            ]),
        )

    if action == "pbdelok":
        bid = parts[2] if len(parts) > 2 else ""
        page = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0
        it = resolve_per_bot_backup(bid)
        if not it:
            await q.answer("Backup already deleted.", show_alert=True)
        else:
            try:
                it["path"].unlink(missing_ok=True)
                await q.answer("Backup deleted.")
            except Exception as e:
                await q.answer(f"Delete failed: {str(e)[:40]}", show_alert=True)
        txt, kb = render_per_bot_backups(page)
        return await safe_edit(q, txt, kb)

    # ── Backups ──
    if action == "backup":
        return await safe_edit(
            q,
            f"{E('backup', '🗄')} <b>𝐇𝐎𝐒𝐓 𝐁𝐀𝐂𝐊𝐔𝐏</b>\n<code>{LINE}</code>\n\nChoose backup scope:",
            KB([
                [btn("📦 𝗖𝗼𝗻𝗳𝗶𝗴 & 𝗟𝗼𝗴𝘀", "adm:bk:cfg", "success")],
                [btn("🗂 𝗙𝘂𝗹𝗹 (+ 𝗔𝗹𝗹 𝗕𝗼𝘁 𝗙𝗶𝗹𝗲𝘀)", "adm:bk:full", "primary")],
                [btn("🗄 𝗣𝗲𝗿-𝗕𝗼𝘁 𝗔𝗿𝗰𝗵𝗶𝘃𝗲𝘀", "adm:pbbk:0", "primary")],
                [btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")],
            ]),
        )
    if action == "bk":
        full = (parts[2] == "full")
        await animate_load(q, "Creating host backup...", delay=0.16)
        ts = time.strftime("%Y%m%d_%H%M%S")
        p = BACKUP_DIR / f"backup_{'full_' if full else ''}{ts}.tar.gz"
        try:
            await asyncio.to_thread(_build_admin_backup, p, full)
            size = p.stat().st_size
            if size > TG_UPLOAD_LIMIT:
                return await safe_edit(q, f"⚠️ Backup is {fmt_bytes(size)}. Saved on server:\n<code>{esc(str(p))}</code>", KB([[btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]]))
            ok, err = await send_path_as_document(context, q.message.chat_id, p, p.name, caption=f"🗄 {'Full ' if full else ''}Host Backup · {fmt_bytes(size)}")
            p.unlink(missing_ok=True)
            return await safe_edit(q, ("✅ Backup sent!" if ok else f"❌ {esc(err)}"), KB([[btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]]))
        except Exception as e:
            return await safe_edit(q, f"❌ Backup failed: {esc(e)}", KB([[btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]]))

    # ── Settings & Stats ──
    if action in ("settings", "exitstop"):
        if action == "exitstop":
            STORE.stop_children_on_exit = not STORE.stop_children_on_exit
            STORE.save()
        kb = KB([
            [btn("🆘 𝗦𝘂𝗽𝗽𝗼𝗿𝘁 & 𝗥𝗲𝗾", "adm:supportcfg", "primary"), btn("🔒 𝗙𝗼𝗿𝗰𝗲 𝗝𝗼𝗶𝗻", "adm:fj", "primary", emoji_key="lock")],
            [btn("🗄 𝗛𝗼𝘀𝘁 𝗕𝗮𝗰𝗸𝘂𝗽", "adm:backup", "primary", emoji_key="backup"), btn("📈 𝗦𝗲𝗿𝘃𝗲𝗿 𝗦𝘁𝗮𝘁𝘀", "adm:stats", "primary", emoji_key="chart")],
            [btn(f"🛑 𝗦𝘁𝗼𝗽 𝗼𝗻 𝗘𝘅𝗶𝘁: {'𝗢𝗡' if STORE.stop_children_on_exit else '𝗢𝗙𝗙'}", "adm:exitstop", "success" if STORE.stop_children_on_exit else "danger"), btn("🧹 𝗖𝗹𝗲𝗮𝗿 𝗟𝗼𝗴𝘀", "adm:clearlogs", "danger")],
            [btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")],
        ])
        return await safe_edit(
            q,
            f"{E('settings', '⚙️')} <b>𝐀𝐃𝐌𝐈𝐍 𝐒𝐄𝐓𝐓𝐈𝐍𝐆𝐒</b>\n<code>{LINE}</code>\n\n"
            f"<blockquote>"
            f"▸ Force Join   : <b>{'ON ✅' if STORE.force_join_enabled else 'OFF ❌'}</b> ({len(STORE.force_channels)} ch)\n"
            f"▸ Key Requests : <b>{'ON ✅' if STORE.key_requests_enabled else 'OFF ❌'}</b>\n"
            f"▸ Stop on Exit : <b>{'ON' if STORE.stop_children_on_exit else 'OFF'}</b>"
            f"</blockquote>",
            kb,
        )

    if action == "stats":
        await animate_load(q, "Reading live telemetry...", delay=0.14)
        mem = read_meminfo()
        ram_txt = "—"
        if "MemTotal" in mem and "MemAvailable" in mem:
            tot, av = mem["MemTotal"], mem["MemAvailable"]
            used = max(0, tot - av)
            ram_txt = f"{used/1024:.0f}/{tot/1024:.0f} MB\n<code>{progress_bar(used, tot, 12)}</code>"
        cores = host_cpu_count()
        live_cpu = PM.total_live_cpu()
        cpu_txt = f"{live_cpu:.1f}% / {cores * 100}% ({cores} core{'s' if cores != 1 else ''})\n<code>{progress_bar(live_cpu, cores * 100.0, 12)}</code>"
        up = "—"
        try:
            up = fmt_duration(float(Path("/proc/uptime").read_text().split()[0]))
        except Exception:
            pass
        sts = PM.list_status(owner_id=None)
        throttled = sum(1 for s in sts if s.get("cpu_throttled"))
        return await safe_edit(
            q,
            f"{E('chart', '📈')} <b>𝐒𝐄𝐑𝐕𝐄𝐑 𝐒𝐓𝐀𝐓𝐒</b>\n<code>{LINE}</code>\n\n"
            f"<blockquote>"
            f"▸ Python : <code>{esc(sys.version.split()[0])}</code>\n"
            f"▸ Uptime : <b>{up}</b>\n"
            f"▸ CPU    : {cpu_txt}\n"
            f"▸ RAM    : {ram_txt}\n"
            f"▸ Bots   : <b>{sum(1 for s in sts if s['running'])}/{len(sts)}</b> running ({throttled} throttled)"
            f"</blockquote>",
            KB([[btn("🔄 𝗥𝗲𝗳𝗿𝗲𝘀𝗵", "adm:stats", "success")], [btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]]),
        )

    if action == "cmd" and user.user_id == STORE.owner_id:
        ud["ui_state"] = "adm_cmd"
        return await safe_edit(q, f"{E('terminal', '🖥')} <b>𝐎𝐖𝐍𝐄𝐑 𝐒𝐇𝐄𝐋𝐋</b>\n<code>{THIN}</code>\n\nSend the shell command to run (confirmation required):", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "adm:home", "danger")]]))


_ACTION_WORDS = {"start": "Starting", "stop": "Stopping", "restart": "Restarting"}


@require_user
async def on_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    if not q or not q.data:
        return
    data = q.data
    user = get_actor(update)

    # Clear active text input prompts when switching menus (except wizard buttons)
    if not data.startswith(("add:", "adm:bcsend", "cmd:")):
        context.user_data.pop("ui_state", None)

    if data == "m:ping":
        t0 = time.perf_counter()
        await q.answer("Pinging...")
        dt = (time.perf_counter() - t0) * 1000
        return await safe_edit(q, f"🏓 <b>𝐏𝐎𝐍𝐆</b>\n<code>{THIN}</code>\n\nResponse latency: <b>{dt:.0f} ms</b>", back_menu_kb())

    if not data.startswith(("adm:apact:", "adm:apbot:", "adm:pbdl:", "adm:pbdelok:")):
        await q.answer()

    if data.startswith("adm:"):
        return await handle_admin_cb(update, context, q, user, data)
    if data.startswith("f:"):
        return await handle_files_cb(update, context, q, user, data)

    # Add Bot inline wizard callbacks
    if data.startswith("add:"):
        d = context.user_data.get("add")
        if not d:
            return await safe_edit(q, render_menu(user), main_menu_kb(user))
        parts = data.split(":")
        if parts[1] == "cmdskip":
            d["command"] = [sys.executable, "-u", "main.py"]
            context.user_data["ui_state"] = "add_ram"
            return await show_ram_step(q, user, edit=True)
        if parts[1] == "ram":
            ram = int(parts[2])
            ok, err = STORE.check_ram(user, ram)
            if not ok:
                return await q.answer(err, show_alert=True)
            d["ram_mb"] = ram
            context.user_data["ui_state"] = "add_cpu"
            return await show_cpu_step(q, user, edit=True)
        if parts[1] == "cpu":
            cpu = int(parts[2])
            ok, err = STORE.check_cpu(user, cpu)
            if not ok:
                return await q.answer(err, show_alert=True)
            d["cpu_pct"] = cpu
            context.user_data.pop("ui_state", None)
            return await safe_edit(
                q,
                f"🔁 <b>𝐀𝐃𝐃 𝐁𝐎𝐓 (𝟓/𝟔) • 𝐀𝐔𝐓𝐎-𝐑𝐄𝐒𝐓𝐀𝐑𝐓</b>\n<code>{THIN}</code>\n\nRAM: <b>{d['ram_mb']} MB</b>  •  CPU: <b>{cpu}%</b>\nRestart automatically on crash?",
                KB([[btn("✅ 𝗬𝗲𝘀 (𝗢𝗡)", "add:auto:yes", "success"), btn("❌ 𝗡𝗼 (𝗢𝗙𝗙)", "add:auto:no", "danger")]]),
            )
        if parts[1] == "auto":
            d["auto"] = (parts[2] == "yes")
            context.user_data["ui_state"] = "add_env"
            return await safe_edit(
                q,
                f"🔐 <b>𝐀𝐃𝐃 𝐁𝐎𝐓 (𝟔/𝟔) • 𝐄𝐍𝐕 𝐕𝐀𝐑𝐒</b>\n<code>{THIN}</code>\n\nSend <code>KEY=VALUE</code> lines, or tap <b>Skip</b>:",
                KB([[btn("⏭ 𝗦𝗸𝗶𝗽", "add:envskip", "primary")], [btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:menu", "danger")]]),
            )
        if parts[1] == "envskip":
            d["env"] = {}
            context.user_data.pop("ui_state", None)
            return await show_add_confirm(q, user, d, edit=True)
        if parts[1] == "save":
            cpu_pct = int(d.get("cpu_pct", DEFAULT_BOT_CPU))
            ok, err = STORE.check_new_bot(user, d["name"], d["ram_mb"], cpu_pct)
            if not ok:
                _clear_ui_state(context, user.user_id)
                return await safe_edit(q, f"⛔ {esc(err)}", back_menu_kb())
            is_adm = bool(user.is_admin or STORE.is_admin(user.user_id))
            entry = BotEntry(
                name=d["name"], owner_id=user.user_id, command=d["command"], workdir=d["workdir"],
                auto_restart=bool(d["auto"]), max_ram_mb=int(d["ram_mb"]), max_cpu=cpu_pct, env=d.get("env") or {},
                approval_status="approved" if is_adm else "pending",
            )
            STORE.bots[entry.name] = entry
            STORE.save()
            await asyncio.to_thread(create_per_bot_backup, entry, "wizard")
            _clear_ui_state(context, user.user_id)
            if is_adm:
                return await safe_edit(
                    q,
                    f"{E('check', '✅')} <b>𝐁𝐎𝐓 𝐂𝐑𝐄𝐀𝐓𝐄𝐃 • {esc(entry.name)}</b>\n<code>{LINE}</code>\n\nRAM: <b>{entry.max_ram_mb} MB</b>  •  CPU: <b>{entry.max_cpu}%</b>\nNext: upload your bot files now, or tap <b>Skip for Now</b>.",
                    KB([
                        [btn("📥 𝗨𝗽𝗹𝗼𝗮𝗱 𝗙𝗶𝗹𝗲𝘀", f"f:up:{entry.name}", "success"), btn("⏭ 𝗦𝗸𝗶𝗽 𝗳𝗼𝗿 𝗡𝗼𝘄", f"b:info:{entry.name}", "primary")],
                        [btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")],
                    ]),
                )
            req = STORE.add_bot_approval(user, entry, source="wizard")
            await notify_admins_bot_approval(context.bot, user, entry, req)
            return await safe_edit(
                q,
                f"⏳ <b>𝐁𝐎𝐓 𝐒𝐔𝐁𝐌𝐈𝐓𝐓𝐄𝐃 • {esc(entry.name)}</b>\n<code>{LINE}</code>\n\n"
                f"<blockquote>▸ Status : <b>Pending Admin Approval</b> (#{req['id']})\n▸ RAM    : <b>{entry.max_ram_mb} MB</b>  •  CPU: <b>{entry.max_cpu}%</b></blockquote>\n"
                f"Next: upload your bot files now (admins can inspect them before approving), or tap <b>Skip for Now</b>.",
                KB([
                    [btn("📥 𝗨𝗽𝗹𝗼𝗮𝗱 𝗙𝗶𝗹𝗲𝘀", f"f:up:{entry.name}", "success"), btn("⏭ 𝗦𝗸𝗶𝗽 𝗳𝗼𝗿 𝗡𝗼𝘄", f"b:info:{entry.name}", "primary")],
                    [btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")],
                ]),
            )

    if data == "m:menu":
        return await safe_edit(q, render_menu(user), main_menu_kb(user))
    if data == "m:tools":
        return await safe_edit(q, render_tools_menu(user), tools_menu_kb())
    if data == "m:add":
        return await start_add_bot_flow(q, context, user)
    if data == "m:redeem":
        context.user_data["ui_state"] = "redeem"
        return await safe_edit(q, render_redeem(user), redeem_kb(user))
    if data == "m:reqkey":
        if not STORE.key_requests_enabled:
            return await q.answer("Key requests are currently closed.", show_alert=True)
        context.user_data["ui_state"] = "reqkey_note"
        return await safe_edit(
            q,
            f"📩 <b>𝐑𝐄𝐐𝐔𝐄𝐒𝐓 𝐀 𝐏𝐋𝐀𝐍 𝐊𝐄𝐘</b>\n<code>{THIN}</code>\n\nSend a short note (e.g. <i>need 30d 512MB</i>) OR tap <b>Send Quick Request</b>:",
            KB([[btn("🚀 𝗦𝗲𝗻𝗱 𝗤𝘂𝗶𝗰𝗸 𝗥𝗲𝗾𝘂𝗲𝘀𝘁", "m:reqkeygo", "success")], [btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", "m:redeem", "danger")]]),
        )
    if data == "m:reqkeygo":
        return await submit_key_request(q, context.bot, user, "")
    if data == "m:support":
        return await safe_edit(q, render_support(), support_kb())
    if data == "m:plan":
        return await safe_edit(q, render_plan(user), plan_kb(user))
    if data == "m:help":
        return await safe_edit(
            q,
            f"📘 <b>𝐇𝐎𝐖 𝐓𝐎 𝐔𝐒𝐄 𝐇𝐎𝐒𝐓 𝐕𝟒</b>\n<code>{LINE}</code>\n\n"
            f"<blockquote>"
            f"▸ <b>Quick Deploy:</b> Simply drop a <code>.py</code>, <code>.sh</code>, or <code>.zip</code> file into chat!\n"
            f"▸ <b>Add Bot:</b> Tap <b>Add Bot</b> for the button-guided setup.\n"
            f"▸ <b>Control:</b> Open <b>My Bots</b> to Start, Stop, Restart, View Logs, Set RAM/Cmd & Manage Files.\n"
            f"▸ <b>Plans:</b> Tap <b>Redeem Key</b> to paste your license key.\n"
            f"▸ <b>Backups:</b> Download full <code>.zip</code> or <code>.tar.gz</code> anytime."
            f"</blockquote>",
            back_menu_kb(),
        )
    if data in ("m:pick:upload", "m:pick:files"):
        text, kb = bot_picker_kb(user, "f:up" if data.endswith("upload") else "f:ls")
        return await safe_edit(q, text, kb)
    if data == "m:mybackup":
        mine = [b for b in STORE.bots.values() if b.owner_id == user.user_id]
        if not mine:
            return await safe_edit(q, "You have no bots to back up.", back_menu_kb())
        await animate_load(q, f"Backing up {len(mine)} bot(s)...", delay=0.14)
        ok, msg = await send_bot_backup(context, q.message.chat_id, user, mine, "zip", f"user{user.user_id}")
        return await safe_edit(q, ("✅ " if ok else "❌ ") + esc(msg), back_menu_kb())
    if data == "m:stats":
        await animate_load(q, "Reading stats...", delay=0.12)
        mem = read_meminfo()
        srv = f"{max(0, mem['MemTotal'] - mem['MemAvailable'])/1024:.0f}/{mem['MemTotal']/1024:.0f} MB" if "MemTotal" in mem and "MemAvailable" in mem else "—"
        cores = host_cpu_count()
        total_cpu = PM.total_live_cpu()
        sts = visible_statuses(user)
        return await safe_edit(
            q,
            f"{E('chart', '📈')} <b>𝐒𝐘𝐒𝐓𝐄𝐌 𝐒𝐓𝐀𝐓𝐒</b>\n<code>{LINE}</code>\n\n"
            f"<blockquote>▸ Host CPU   : <b>{total_cpu:.1f}% / {cores * 100}%</b> ({cores} core{'s' if cores != 1 else ''})\n▸ Server RAM : <b>{srv}</b>\n▸ Running    : <b>{sum(1 for s in sts if s['running'])}/{len(sts)}</b>\n{quota_block(user)}</blockquote>",
            back_menu_kb(),
        )
    if data.startswith("m:list:"):
        return await _show_bots(q, user, page=int(data.split(":")[2]))

    if data == "cmd:cancel":
        context.user_data.pop("pending_cmd", None)
        return await safe_edit(q, "❌ Cancelled.", KB([[btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]]))
    if data == "cmd:run":
        if user.user_id != STORE.owner_id:
            return
        cmd = context.user_data.pop("pending_cmd", None)
        if not cmd:
            return await safe_edit(q, "No pending command.", KB([[btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]]))
        await animate_load(q, "Executing shell command...", delay=0.12)
        proc = await asyncio.create_subprocess_exec(
            "sh", "-c", cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, cwd=str(BASE_DIR), start_new_session=True
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
            body = esc_pre(out.decode("utf-8", errors="replace"), 2800) or "(no output)"
            return await safe_edit(q, f"Exit: <b>{proc.returncode}</b>\n<pre>{body}</pre>", KB([[btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]]))
        except asyncio.TimeoutError:
            signal_pid_or_group(proc.pid, signal.SIGKILL, proc.pid)
            return await safe_edit(q, "⏱ Command timed out.", KB([[btn("⬅️ 𝗔𝗱𝗺𝗶𝗻", "adm:home", "primary")]]))

    # Bot actions (b: / i:)
    parts = data.split(":", 2)
    if len(parts) == 3 and parts[0] in ("b", "i"):
        origin, action, name = parts
        entry = owned_bot(user, name)
        if not entry:
            return await safe_edit(q, "❌ Bot not found.", back_menu_kb())
        if action in ("start", "stop", "restart"):
            await animate_load(q, f"{_ACTION_WORDS[action]} {name}...", delay=0.14)
            ok, msg = await (PM.start(name, str(user.user_id)) if action == "start" else (PM.stop(name, str(user.user_id), True) if action == "stop" else PM.restart(name, str(user.user_id))))
            note = ("✅ " if ok else "❌ ") + msg
            if origin == "i":
                s = PM.get_status(name)
                return await safe_edit(q, render_info(s, note), info_kb(s, viewer=user))
            return await _show_bots(q, user, note)
        if action == "logs":
            raw = PM.tail_log(name, 100)
            body = esc_pre(raw) if raw.strip() else "(empty)"
            return await safe_edit(
                q,
                f"📜 <b>𝐋𝐎𝐆𝐒 • {esc(name)}</b>\n<code>{THIN}</code>\n<pre>{body}</pre>",
                KB([[btn("🔄 𝗥𝗲𝗳𝗿𝗲𝘀𝗵", f"b:logs:{name}", "primary"), btn("ℹ️ 𝗜𝗻𝗳𝗼", f"b:info:{name}", "primary")], [btn("📋 𝗕𝗼𝘁𝘀", "m:list:0", "primary"), btn("🏠 𝗠𝗲𝗻𝘂", "m:menu", "primary")]]),
            )
        if action == "info":
            s = PM.get_status(name)
            return await safe_edit(q, render_info(s), info_kb(s, viewer=user))
        if action == "auto":
            if not user.is_admin and not entry.auto_restart and STORE.approval_status_for_bot(entry) == "rejected":
                s = PM.get_status(name)
                return await safe_edit(q, render_info(s, "⛔ Cannot enable auto-restart on a rejected bot."), info_kb(s, viewer=user))
            entry.auto_restart = not entry.auto_restart
            STORE.save()
            s = PM.get_status(name)
            return await safe_edit(q, render_info(s, f"Auto-restart: {'ON' if entry.auto_restart else 'OFF'}"), info_kb(s, viewer=user))
        if action == "clearlog":
            PM.clear_logs(name)
            s = PM.get_status(name)
            return await safe_edit(q, render_info(s, "🧹 Logs cleared."), info_kb(s, viewer=user))
        if action == "ram":
            context.user_data["ui_state"] = "set_ram"
            context.user_data["ui_data"] = {"bot": name}
            return await safe_edit(q, f"🧠 <b>𝐒𝐄𝐓 𝐑𝐀𝐌 • {esc(name)}</b>\n<code>{THIN}</code>\n\nSend the new RAM limit in MB ({MIN_BOT_RAM_MB}–{MAX_BOT_RAM_MB}):", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"b:info:{name}", "danger")]]))
        if action == "cpu":
            context.user_data["ui_state"] = "set_cpu"
            context.user_data["ui_data"] = {"bot": name}
            owner = STORE.users.get(entry.owner_id) or STORE.get_or_create(entry.owner_id)
            free_c = STORE.cpu_remaining(owner, exclude=entry.name)
            avail = "Unlimited (Admin)" if free_c is None else f"{max(0, free_c)}% available"
            return await safe_edit(
                q,
                f"⚡ <b>𝐒𝐄𝐓 𝐂𝐏𝐔 • {esc(name)}</b>\n<code>{THIN}</code>\n\nCurrent: <b>{entry.max_cpu}%</b>  •  Pool: <b>{avail}</b>\nSend the new CPU limit in % ({MIN_BOT_CPU}–{MAX_BOT_CPU}):",
                KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"b:info:{name}", "danger")]]),
            )
        if action == "cmd":
            context.user_data["ui_state"] = "set_cmd"
            context.user_data["ui_data"] = {"bot": name}
            return await safe_edit(q, f"⚙️ <b>𝐒𝐄𝐓 𝐂𝐎𝐌𝐌𝐀𝐍𝐃 • {esc(name)}</b>\n<code>{THIN}</code>\n\nSend the new start command (e.g. <code>python main.py</code>):", KB([[btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"b:info:{name}", "danger")]]))
        if action == "del":
            return await safe_edit(
                q,
                f"🗑 <b>Delete {esc(name)}?</b>\n<code>{THIN}</code>\n\n• <b>Bot Only:</b> keeps files on disk\n• <b>Bot + Files:</b> permanently wipes folder",
                KB([[btn("🗑 𝗕𝗼𝘁 𝗢𝗻𝗹𝘆", f"b:delok:{name}", "danger"), btn("🗑 𝗕𝗼𝘁 + 𝗙𝗶𝗹𝗲𝘀", f"b:delall:{name}", "danger")], [btn("✖️ 𝗖𝗮𝗻𝗰𝗲𝗹", f"b:info:{name}", "primary")]]),
            )
        if action in ("delok", "delall"):
            ok, msg = await PM.remove(name, str(user.user_id), delete_files=(action == "delall"))
            return await _show_bots(q, user, ("✅ " if ok else "❌ ") + msg)


# =========================================================
# LIFECYCLE
# =========================================================
async def error_handler(update, context: ContextTypes.DEFAULT_TYPE):
    err = str(context.error)
    if TOKEN:
        err = err.replace(TOKEN, "***TOKEN***")
    log.error("Error: %s", err, exc_info=context.error)


def seed_admins_from_env():
    changed = False
    env_owner = os.getenv("HOST_BOT_OWNER_ID", "").strip()
    env_admins = [int(p.strip()) for p in os.getenv("HOST_BOT_ADMINS", "").split(",") if p.strip().lstrip("-").isdigit()]
    if env_owner.lstrip("-").isdigit() and STORE.owner_id != int(env_owner):
        STORE.owner_id = int(env_owner)
        changed = True
    elif not STORE.owner_id and env_admins:
        STORE.owner_id = env_admins[0]
        changed = True
    for uid in ([STORE.owner_id] if STORE.owner_id else []) + env_admins:
        if uid not in STORE.admins:
            STORE.admins.append(uid)
            changed = True
        u = STORE.users.get(uid) or STORE.get_or_create(uid)
        if not u.is_admin:
            u.is_admin = True
            changed = True
        if u.plan_name in ("none", ""):
            u.plan_name = "owner" if uid == STORE.owner_id else "admin"
            changed = True
    if changed:
        STORE.save()


async def seed_channels_from_env(app):
    raw = os.getenv("HOST_BOT_FORCE_CHANNELS", "").strip()
    if not raw or STORE.force_channels:
        return
    for part in raw.split(","):
        ref = parse_chat_ref(part)
        if ref is None:
            continue
        try:
            chat = await app.bot.get_chat(ref)
            link = f"https://t.me/{chat.username}" if getattr(chat, "username", None) else (getattr(chat, "invite_link", None) or "")
            STORE.force_channels.append({
                "chat": str(chat.id),
                "title": chat.title or str(chat.id),
                "link": link,
                "username": getattr(chat, "username", "") or "",
            })
        except TelegramError as e:
            log.warning("Could not seed force-join channel %s: %s", part, e)
    if STORE.force_channels:
        STORE.force_join_enabled = True
        STORE.save()


async def post_init(app):
    seed_admins_from_env()
    await seed_channels_from_env(app)
    await sync_bot_commands(app.bot)
    await PM.startup()
    log.info("Host Manager Bot v4.1 ready (owner=%s, admins=%s)", STORE.owner_id, STORE.admins)


async def post_shutdown(app):
    await PM.shutdown(stop_children=STORE.stop_children_on_exit)


def main():
    if not TOKEN:
        print("Missing bot token! Set HOST_BOT_TOKEN env var or put your token in token.txt next to Hostv4.py.")
        return

    app = (
        ApplicationBuilder()
        .token(TOKEN)
        .defaults(Defaults(parse_mode=ParseMode.HTML))
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .build()
    )

    # Simple user '/' commands
    app.add_handler(CommandHandler(["start", "menu"], cmd_start))
    app.add_handler(CommandHandler(["bots", "list"], cmd_bots))
    app.add_handler(CommandHandler("add", cmd_add))
    app.add_handler(CommandHandler(["plan", "myplan"], cmd_plan))
    app.add_handler(CommandHandler("redeem", cmd_redeem))
    app.add_handler(CommandHandler("support", cmd_support))
    app.add_handler(CommandHandler("ping", cmd_ping))
    app.add_handler(CommandHandler("cancel", cmd_cancel))

    # Full admin & owner '/' commands
    app.add_handler(CommandHandler("admin", cmd_admin))
    app.add_handler(CommandHandler(
        ["users", "keys", "approvals", "requests", "allbots", "pbbackups", "broadcast", "forcejoin", "backup", "stats", "cmd"],
        cmd_adm_shortcut,
    ))

    app.add_handler(CallbackQueryHandler(on_verify_join, pattern=r"^fj:verify$"))
    app.add_handler(CallbackQueryHandler(on_callback))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    app.add_handler(MessageHandler((filters.PHOTO | filters.VIDEO | filters.AUDIO | filters.VOICE | filters.ANIMATION), handle_non_text_bc))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text))
    app.add_error_handler(error_handler)

    log.info("Host Manager Bot v4 starting...")
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, SystemExit):
        pass
