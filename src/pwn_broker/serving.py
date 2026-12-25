"""A small web server, in the background, that offers files to the targets: the current target's
upload folder, and the files the box's tools put in /opt/pwn-broker/upload.

The prompt binds the socket itself, so a port in use or an address this machine does not have is
said at once, then hands it to a child process of its own that serves until `serve stop`, or until
the box that started it is finished. The marker in /opt/pwn-broker/run/serve names that process
by its ID, its start time and its command line, so a reused process ID is never signalled.
"""

import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import string
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from pwn_broker import boxes, toolstate
from pwn_broker.model import Box, Target
from pwn_broker.paths import AppPaths
from pwn_broker.store import StoreError, read_toml, write_toml

MODULE = "pwn_broker.serving"
UPLOAD = "upload"
POLL = 0.1
NONE_RUNNING = "nothing is being served"
NO_TUNNEL = "no tunnel is up; name an interface or address, such as: serve eth0"
LOG_LINES = 20
# how long the prompt waits for the server's line that it is answering
READY_WAIT = 3.0
# the random first part of every URL: 62**6, some 57 billion, so no one guesses it
SECRET_LENGTH = 6
SECRET_LETTERS = string.ascii_letters + string.digits
# a connection that sends nothing, or takes nothing, for this long is closed: one left open would
# hold a thread, a descriptor and, in an upload, the room promised to it
IDLE_TIMEOUT = 30.0
# once the log is larger than LOG_MAX, only its last LOG_KEEP bytes are kept
LOG_MAX = 1024**2
LOG_KEEP = LOG_MAX // 2
# what the log keeps of a request line or of an error's text
MAX_LOGGED = 200
# the log's tail is read in blocks of this size, from the end
TAIL_BLOCK = 8192


def new_secret() -> str:
    return "".join(secrets.choice(SECRET_LETTERS) for _ in range(SECRET_LENGTH))


def ready_line(pid: int) -> str:
    return f"listening, process {pid}"


def _said(paths: "AppPaths", line: str) -> bool:
    return any(row.endswith("  " + line) for row in log_tail(paths, 5))


class ServeError(Exception):
    pass


@dataclass
class Marker:
    pid: int
    start: str
    box_id: str
    box_name: str
    target: str
    folder: str
    secret: str
    address: str
    port: int
    started: datetime


def _folder(paths: AppPaths) -> Path:
    return paths.run / "serve"


def _marker_path(paths: AppPaths) -> Path:
    return _folder(paths) / "marker.toml"


def log_path(paths: AppPaths) -> Path:
    return _folder(paths) / "serve.log"


def url(address: str, port: int, path: str = "/") -> str:
    host = f"[{address}]" if ":" in address else address
    shown = host if port == 80 else f"{host}:{port}"
    return f"http://{shown}{path}"


def default_port(root: bool) -> int:
    # 80 makes the shortest download line, and only root may bind it
    return 80 if root else 8000


# ---- the real process checks; ours() looks them up when called, so tests can refuse them


def pid_alive(pid: int) -> bool:
    return boxes.pid_alive(pid)


def process_start(pid: int) -> str | None:
    return toolstate.process_start(pid)


def process_cmdline(pid: int) -> list[str] | None:
    if sys.platform == "win32":
        return None
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    return raw.decode("utf-8", "replace").split("\0")


# ---- the marker


def _read_marker(paths: AppPaths) -> Marker | None:
    try:
        data = read_toml(_marker_path(paths))
    except StoreError:
        return None
    kinds = {
        "pid": int, "start": str, "box_id": str, "box_name": str, "target": str,
        "folder": str, "secret": str, "address": str, "port": int, "started": datetime,
    }  # fmt: skip
    for key, kind in kinds.items():
        value = data.get(key)
        if not isinstance(value, kind) or isinstance(value, bool):
            return None
    if data["pid"] < 1 or not data["start"]:
        return None
    return Marker(**{key: data[key] for key in kinds})


def ours(
    paths: AppPaths,
    *,
    alive: Callable[[int], bool] | None = None,
    started: Callable[[int], str | None] | None = None,
    cmdline: Callable[[int], list[str] | None] | None = None,
) -> Marker | None:
    """The marker, only while its process is alive, has the recorded start time and is the server."""
    marker = _read_marker(paths)
    if marker is None:
        return None
    if not (alive if alive is not None else pid_alive)(marker.pid):
        try:
            _marker_path(paths).unlink(missing_ok=True)
        except OSError:
            pass
        return None
    if (started if started is not None else process_start)(marker.pid) != marker.start:
        return None
    argv = (cmdline if cmdline is not None else process_cmdline)(marker.pid) or []
    if not any(MODULE in part for part in argv):
        return None
    return marker


# ---- where to listen


def interfaces(run: Callable = subprocess.run) -> dict[str, list[str]]:
    """Each interface's IPv4 addresses, from `ip`; empty when it cannot be read."""
    try:
        done = run(
            ["ip", "-j", "-4", "addr", "show"],
            capture_output=True, text=True, errors="replace", timeout=2, check=False,
        )  # fmt: skip
        if done.returncode != 0:
            return {}
        found: dict[str, list[str]] = {}
        for entry in json.loads(done.stdout):
            addresses = []
            for info in entry.get("addr_info") or []:
                if info.get("family") == "inet":
                    addresses.append(str(ipaddress.IPv4Address(info.get("local"))))
            found[str(entry["ifname"])] = addresses
        return found
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError):
        return {}


def resolve(given: str | None, tunnel: str | None, known: dict[str, list[str]]) -> str:
    """The address to listen on: the tunnel's when nothing is given, an interface's first IPv4
    address, or an address of this machine. 0.0.0.0 is taken as asked: every interface."""
    if given is None:
        if tunnel is None:
            raise ServeError(NO_TUNNEL)
        return tunnel
    if given in known:
        if not known[given]:
            raise ServeError(f"{given} has no IPv4 address")
        return known[given][0]
    try:
        address = str(ipaddress.IPv4Address(given))
    except ValueError:
        names = ", ".join(sorted(known)) or "none found"
        raise ServeError(f"{given} is neither an interface nor an IPv4 address (interfaces: {names})") from None
    if address != "0.0.0.0" and known and address not in {a for found in known.values() for a in found}:
        raise ServeError(f"{address} is not an address of this machine")
    return address


def parse_port(text: str | None, root: bool) -> int:
    if text is None:
        return default_port(root)
    if not (text.isascii() and text.isdecimal()) or not 1 <= int(text) <= 65535:
        raise ServeError(f"not a port: {text}")
    return int(text)


# ---- what is offered


def target_folder(box: Box, target: Target) -> Path:
    return box.path / "targets" / target.name / UPLOAD


def _visible(name: str) -> bool:
    return not name.startswith(".")


def _walk(root: Path, prefix: str) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    try:
        entries = sorted(os.scandir(root), key=lambda e: e.name)
    except OSError:
        return found
    for entry in entries:
        if not _visible(entry.name) or entry.is_symlink():
            continue
        if entry.is_dir(follow_symlinks=False):
            found += _walk(Path(entry.path), f"{prefix}{entry.name}/")
        elif entry.is_file(follow_symlinks=False):
            found.append((f"{prefix}{entry.name}", Path(entry.path)))
    return found


def _tool_folder(tools: Path, name: str) -> bool:
    # a tool's files are in a folder of its name; a link there is no tool's folder
    path = tools / name
    return _visible(name) and path.is_dir() and not path.is_symlink()


def offered(folder: Path, tools: Path) -> list[tuple[str, Path]]:
    """Every file served, by URL path: the target's at the top, each tool's under its name. A name
    at the top that is also a tool's folder is the tool's. A file that sits beside the tools'
    folders, in none of them, is no tool's and is not served."""
    try:
        tool_names = sorted(e.name for e in os.scandir(tools) if _tool_folder(tools, e.name))
    except OSError:
        tool_names = []
    mine = [(p, f) for p, f in _walk(folder, "/") if p.split("/")[1] not in tool_names]
    theirs: list[tuple[str, Path]] = []
    for name in tool_names:
        theirs += _walk(tools / name, f"/{name}/")
    return mine + theirs


def link_path(path: str) -> str:
    """A served path as it goes in a URL. A name that is not UTF-8 goes as the bytes it is."""
    return urllib.parse.quote(os.fsencode(path))


# starting with a letter: PowerShell reads a word starting with - as a parameter, and one starting
# with a digit as a number (0x10, 1kb)
_PLAIN_NAME = re.compile(r"[A-Za-z][A-Za-z0-9._-]*")
# PowerShell takes each of these as a single quote, and a doubled one as that character
_SINGLE_QUOTES = "'\u2018\u2019\u201a\u201b"
# what a file name on Windows cannot hold
_NOT_ON_WINDOWS = frozenset('<>:"/\\|?*')


def _powershell_quoted(text: str) -> str:
    return "'" + "".join(c * 2 if c in _SINGLE_QUOTES else c for c in text) + "'"


def _powershell_word(name: str) -> str:
    # pasted into PowerShell on the target: a name with a space, ; or $ in it is one quoted word
    if _PLAIN_NAME.fullmatch(name):
        return name
    return _powershell_quoted(name)


def windows_name(name: str) -> str:
    """The name a file is saved under on Windows: "_" for each character a name there cannot hold,
    and for each byte of a name that is not UTF-8."""
    return "".join(
        "_" if c in _NOT_ON_WINDOWS or ord(c) < 0x20 or 0xD800 <= ord(c) < 0xE000 else c for c in name
    )


def _windows_line(link: str, name: str) -> str:
    saved = windows_name(name)
    if "[" in saved or "]" in saved:
        # Windows PowerShell 5.1 reads [ and ] after -OutFile as a wildcard pattern, quoted or not,
        # and has no literal form of it; .NET takes the whole path as it is written
        there = f"(Join-Path $pwd {_powershell_quoted(saved)})"
        return f"(New-Object Net.WebClient).DownloadFile({_powershell_quoted(link)}, {there})"
    return f"iwr {link} -OutFile {_powershell_word(saved)}"


def download_lines(os_name: str, link: str, name: str) -> list[str]:
    """The line to paste on the target for one file, by the box's OS; both kinds when it is neither."""
    windows = _windows_line(link, name)
    linux = f"wget {link}"
    kind = os_name.strip().lower()
    if kind.startswith("win"):
        return [windows]
    if kind in ("linux", "unix", "freebsd", "openbsd", "macos") or kind.endswith("bsd"):
        return [linux]
    return [linux, windows]


# ---- receiving, for a target to send files back


LOOT = "loot"
# one file a target sends: large enough for a disk image's worth of loot, small enough to bound it
MAX_RECEIVE = 4 * 1024**3
# what is left free on the disk after a file is taken in
ROOM_LEFT = 1024**3
MAX_NAME_BYTES = 200


class NoRoom(Exception):
    pass


def loot_folder(upload: Path) -> Path:
    # the target's upload folder and its loot folder sit side by side
    return upload.parent / LOOT


def received_name(request_path: str, secret: str) -> str | None:
    """The file name a PUT asks to save, or None: the path must be the run's secret and one plain
    name, with no folder, no dot at the start and nothing unprintable."""
    parts = [p for p in urllib.parse.unquote(request_path.split("?", 1)[0]).split("/") if p]
    if len(parts) != 2 or not hmac.compare_digest(parts[0].encode(), secret.encode()):
        return None
    name = parts[1]
    if not _visible(name) or name in (".", "..") or "\\" in name or not name.isprintable():
        return None
    if len(name.encode("utf-8", "surrogateescape")) > MAX_NAME_BYTES:
        return None
    return name


def _free_name(folder: Path, name: str) -> list[Path]:
    stem, suffix = Path(name).stem, Path(name).suffix
    return [folder / (name if n == 1 else f"{stem}-{n}{suffix}") for n in range(1, 1000)]


def receive_into(loot: Path, name: str, size: int, reader) -> Path:
    """Write exactly `size` bytes from `reader` into loot/, under `name` or, when that is taken,
    `name-2` and on: never over a file that is there. Written to a temporary name first, which
    the box's file scan leaves out, so a cut transfer leaves nothing behind."""
    if loot.is_symlink():
        raise OSError(f"{loot} is a link")
    loot.mkdir(parents=True, exist_ok=True)
    # each upload has a thread of its own: it counts what the others still have to write
    with _PROMISED.lock:
        if size > shutil.disk_usage(loot).free - ROOM_LEFT - _PROMISED.bytes:
            raise NoRoom()
        _PROMISED.bytes += size
    try:
        return _write_into(loot, name, size, reader)
    finally:
        with _PROMISED.lock:
            _PROMISED.bytes -= size


class _Promised:
    """The bytes the uploads still being written may yet take."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.bytes = 0


_PROMISED = _Promised()


def _write_into(loot: Path, name: str, size: int, reader) -> Path:
    from pwn_broker.filescan import TEMP_PREFIX, TEMP_SUFFIX

    tmp = loot / f"{TEMP_PREFIX}{secrets.token_hex(8)}{TEMP_SUFFIX}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as out:
            left = size
            while left:
                piece = reader.read(min(left, 64 * 1024))
                if not piece:
                    raise OSError("the transfer was cut short")
                out.write(piece)
                left -= len(piece)
        for dest in _free_name(loot, name):
            try:
                # a link fails on a name that is there; nothing is ever replaced
                os.link(tmp, dest)
            except FileExistsError:
                continue
            return dest
        raise OSError(f"no free name for {name}")
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def upload_lines(os_name: str, base: str) -> list[str]:
    """The line a target runs to send a file back, by the box's OS; `base` ends in /."""
    # -UseBasicParsing: without it Windows PowerShell 5.1 asks before it parses the answer, and in
    # a shell that cannot ask (-NonInteractive, or one with no console) the line fails after the
    # file was saved, so a second try saves it twice. The download line needs none: with -OutFile
    # the answer is not parsed.
    windows = f"iwr -UseBasicParsing -Method PUT -InFile <file> {base}<file>"
    linux = f"curl -T <file> {base}"
    kind = os_name.strip().lower()
    if kind.startswith("win"):
        return [windows]
    if kind in ("linux", "unix", "freebsd", "openbsd", "macos") or kind.endswith("bsd"):
        return [linux]
    return [linux, windows]


# ---- starting and stopping


# The middle process starts the server in a session of its own, prints its ID and exits. The
# prompt reaps the middle one at once; the server, left with no parent, is reaped by init when it
# ends, so it never lingers as a zombie whose ID still looks alive to the checks. Its standard
# input, which it does not read, becomes the server's.
LAUNCH = (
    "import subprocess, sys; fd = int(sys.argv[1]); out = open(sys.argv[2], 'ab'); "
    "child = subprocess.Popen(sys.argv[3:], pass_fds=(fd,), stdout=out, "
    "stderr=out, cwd='/', start_new_session=True); print(child.pid)"
)


def spawn(argv: list[str], fd: int, log: Path, secret: str) -> int | None:
    """Start the server through a middle process; its process ID, or None when it did not start.

    The secret goes to its standard input: every user of the machine can read a command line."""
    done = subprocess.run(
        [sys.executable, "-I", "-c", LAUNCH, str(fd), str(log), *argv],
        pass_fds=(fd,), input=f"{secret}\n", capture_output=True, text=True, cwd="/", timeout=10,
        check=False,
    )  # fmt: skip
    text = done.stdout.strip()
    return int(text) if done.returncode == 0 and text.isdecimal() else None


def child_argv(fd: int, log: Path, folder: Path, tools: Path) -> list[str]:
    # -I keeps the child from importing anything from its folder or the environment; the package's
    # own folder is put on the path by hand, for a checkout that is not installed
    here = str(Path(__file__).resolve().parent.parent)
    # with -c, sys.argv is ['-c', MODULE, ...]: the module's name only marks the process as the server
    code = f"import sys; sys.path.insert(0, {here!r}); import {MODULE} as s; s.main(sys.argv[2:])"
    return [sys.executable, "-I", "-c", code, MODULE, str(fd), str(log), str(folder), str(tools)]


def start(
    paths: AppPaths,
    box: Box,
    target: Target,
    address: str,
    port: int,
    *,
    clock: Callable[[], datetime],
    spawn: Callable[[list[str], int, Path, str], int | None] = spawn,
    alive: Callable[[int], bool] | None = None,
    started: Callable[[int], str | None] | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> Marker:
    folder = target_folder(box, target)
    folder.mkdir(parents=True, exist_ok=True)
    run = _folder(paths)
    run.mkdir(mode=0o700, parents=True, exist_ok=True)
    log = log_path(paths)
    secret = new_secret()
    try:
        sock = socket.create_server((address, port))
    except PermissionError:
        raise ServeError(f"port {port} needs root; give another, such as: serve {address} 8000") from None
    except OSError as exc:
        reason = exc.strerror or str(exc)
        raise ServeError(f"cannot listen on {address} port {port}: {reason}") from None
    try:
        # the server cuts the log as it grows; here, one left large by an earlier run
        trim_log(log)
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(f"{clock():%Y-%m-%d %H:%M:%S}  serving {url(address, port)} for {box.name}/{target.name}\n")
        os.chmod(log, 0o600)
        pid = spawn(child_argv(sock.fileno(), log, folder, paths.upload), sock.fileno(), log, secret)
    finally:
        # the server holds its own copy; this prompt never answers on it
        sock.close()
    if pid is None:
        raise ServeError("the server did not start; see: serve log")
    living = alive if alive is not None else pid_alive
    # only the server's own line says it is answering; being alive for a moment proves nothing
    said = ready_line(pid)
    for _ in range(int(READY_WAIT / POLL)):
        if not living(pid) or _said(paths, said):
            break
        sleep(POLL)
    begun = (started if started is not None else process_start)(pid)
    if not living(pid) or not _said(paths, said) or not begun:
        if living(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        raise ServeError("the server did not start; see: serve log")
    marker = Marker(pid, begun, box.id, box.name, target.name, str(folder), secret, address, port, clock())
    write_toml(_marker_path(paths), asdict(marker))
    return marker


def stop(
    paths: AppPaths,
    *,
    kill: Callable[[int, int], None] = os.kill,
    sleep: Callable[[float], None] = time.sleep,
    wait: float = 3.0,
    **checks,
) -> Marker:
    """Signal the server only once ours() has checked its ID, start time and command line."""
    marker = ours(paths, **checks)
    if marker is None:
        raise ServeError(NONE_RUNNING)
    try:
        kill(marker.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    for _ in range(max(1, int(wait / POLL))):
        if ours(paths, **checks) is None:
            break
        sleep(POLL)
    else:
        raise ServeError(f"the server (process {marker.pid}) did not stop")
    try:
        _marker_path(paths).unlink(missing_ok=True)
    except OSError:
        pass
    return marker


def log_tail(paths: AppPaths, lines: int = LOG_LINES) -> list[str]:
    """The log's last lines, read from its end: never the whole file for a few lines of it."""
    if lines <= 0:
        return []
    try:
        with open(log_path(paths), "rb") as fh:
            start = fh.seek(0, os.SEEK_END)
            tail = b""
            # one line more than asked for, so the first one kept is whole
            while start > 0 and tail.count(b"\n") <= lines:
                step = min(TAIL_BLOCK, start)
                start -= step
                fh.seek(start)
                tail = fh.read(step) + tail
    except OSError:
        return []
    return tail.decode("utf-8", "replace").splitlines()[-lines:]


def trim_log(path: Path) -> None:
    """Cut a log larger than LOG_MAX down to its last LOG_KEEP bytes, from the start of a line.
    The file is cut where it is, never replaced: the server's own output is appended to it by
    name and by an open descriptor, and both go on writing to its end."""
    try:
        with open(path, "rb") as fh:
            size = fh.seek(0, os.SEEK_END)
            if size <= LOG_MAX:
                return
            fh.seek(size - min(LOG_KEEP, size))
            tail = fh.read()
        first = tail.find(b"\n")
        os.truncate(path, 0)
        with open(path, "ab") as fh:
            fh.write(tail[first + 1 :] if first >= 0 else b"")
    except OSError:
        pass


def _logger(log_file: Path) -> Callable[[str], None]:
    """What writes one line to the log. Every request has a thread of its own, so one at a time."""
    lock = threading.Lock()

    def log(line: str) -> None:
        with lock:
            try:
                with open(log_file, "a", encoding="utf-8", errors="replace") as fh:
                    fh.write(line + "\n")
                    fh.flush()
                    size = os.fstat(fh.fileno()).st_size
            except OSError:
                return
            if size > LOG_MAX:
                trim_log(log_file)

    return log


# ---- the server, in the child process


def _inside(path: Path, root: Path) -> bool:
    try:
        real, base = os.path.realpath(path), os.path.realpath(root)
    except OSError:
        return False
    return real == base or real.startswith(base.rstrip(os.sep) + os.sep)


def find(folder: Path, tools: Path, request_path: str, secret: str) -> Path | None:
    """The file a URL path names, or None. The path starts with the run's secret. Read on every
    request, so a file dropped in later is served; a dot name, a link, a folder or anything
    outside the two folders is not."""
    # surrogateescape: a file whose name is not UTF-8 is asked for by its bytes, as its line has them
    asked = urllib.parse.unquote(request_path.split("?", 1)[0], errors="surrogateescape")
    parts = [p for p in asked.split("/") if p]
    if not parts or not hmac.compare_digest(parts[0].encode("utf-8", "surrogateescape"), secret.encode()):
        return None
    parts = parts[1:]
    if not parts or any(p in (".", "..") or not _visible(p) or "\0" in p for p in parts):
        return None
    # a backslash is part of a name here, as the listing has it, and a separator only on Windows
    if os.sep != "/" and any(os.sep in p for p in parts):
        return None
    # under a tool's name only the tool's own files, as the listing has it; what sits beside the
    # tools' folders is no tool's, and a top-level name is then looked for in the target's folder
    for root in ((tools,) if _tool_folder(tools, parts[0]) else (folder,)):
        candidate = root.joinpath(*parts)
        # a link anywhere on the way is refused, as the listing leaves links out
        steps = [root.joinpath(*parts[: n + 1]) for n in range(len(parts))]
        if any(step.is_symlink() for step in steps):
            continue
        if not candidate.is_file() or not _inside(candidate, root):
            continue
        return candidate
    return None


def _shown(text: str) -> str:
    # what a client sent, with anything unprintable made visible, so a log line stays one line,
    # and cut, so a request line of 60,000 characters does not fill the log
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text if len(text) <= MAX_LOGGED else text[:MAX_LOGGED] + "..."


def _stamp() -> str:
    return f"{datetime.now().astimezone():%Y-%m-%d %H:%M:%S}"


def _handler(
    folder: Path, tools: Path, secret: str, log: Callable[[str], None], idle: float = IDLE_TIMEOUT
) -> type[BaseHTTPRequestHandler]:
    loot = loot_folder(folder)

    class Handler(BaseHTTPRequestHandler):
        server_version = "pwn-broker"
        sys_version = ""
        # 1.1, so a client that sends Expect: 100-continue before a large upload is answered at once
        protocol_version = "HTTP/1.1"
        # each read and each write on the connection waits this long and no longer
        timeout = idle
        saved = ""

        def _answer(self, body: bool) -> None:
            # no listing, of / or any folder: only a request for a file by its exact name is answered,
            # so whoever reaches the address learns nothing of what else is offered
            found = find(folder, tools, self.path, secret)
            try:
                fh = open(found, "rb") if found is not None else None
            except OSError:
                fh = None
            if fh is None:
                self._head(404, 10, "text/plain; charset=utf-8")
                if body:
                    self.wfile.write(b"not found\n")
                return
            with fh:
                self._head(200, os.fstat(fh.fileno()).st_size, "application/octet-stream")
                if body:
                    shutil.copyfileobj(fh, self.wfile)

        def _reply(self, status: int, text: str) -> None:
            data = text.encode()
            self._head(status, len(data), "text/plain; charset=utf-8")
            self.wfile.write(data)

        def do_PUT(self) -> None:  # noqa: N802
            name = received_name(self.path, secret)
            length = self.headers.get("Content-Length", "")
            if name is None or not (length.isascii() and length.isdecimal()):
                # the body is not read, so the connection cannot be used again
                self.close_connection = True
                self._reply(404 if name is None else 411, "not found\n" if name is None else "length required\n")
                return
            size = int(length)
            if size > MAX_RECEIVE:
                self.close_connection = True
                self._reply(413, "too large\n")
                return
            try:
                dest = receive_into(loot, name, size, self.rfile)
            except NoRoom:
                self.close_connection = True
                self._reply(507, "not enough space\n")
                return
            except TimeoutError:
                # the sender went quiet: by now the room promised to it is free and its part gone
                self.close_connection = True
                self._reply(408, "timed out\n")
                return
            except OSError:
                self.close_connection = True
                self._reply(500, "not saved\n")
                return
            self.saved = f"  saved {LOOT}/{dest.name}"
            self._reply(201, f"saved {dest.name}\n")

        def _head(self, status: int, size: int, kind: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(size))
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            self._answer(True)

        def do_HEAD(self) -> None:  # noqa: N802
            self._answer(False)

        def log_request(self, code="-", size="-") -> None:
            # every answer passes through here, a malformed request's 400 included
            status = getattr(code, "value", code)
            line = _shown(getattr(self, "requestline", "") or "-")
            saved, self.saved = self.saved, ""
            log(f"{_stamp()}  {self.client_address[0]}  {line}  {status}{saved}")

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            pass

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler: type[BaseHTTPRequestHandler], log: Callable[[str], None], **options) -> None:
        super().__init__(address, handler, **options)
        self._log = log

    def handle_error(self, request, client_address) -> None:
        # a client that hangs up part of the way through is one line in the log, as a request is;
        # the default writes a traceback of some sixty lines for each
        exc = sys.exc_info()[1]
        if isinstance(exc, OSError) and exc.strerror:
            why = exc.strerror
        else:
            why = f"{type(exc).__name__}: {exc}"
        self._log(f"{_stamp()}  {client_address[0]}  the connection ended early: {_shown(why)}")


def _given_secret() -> str:
    """The run's secret, which start sends on standard input; that is /dev/null from then on."""
    secret = sys.stdin.readline().strip()
    if not secret:
        sys.exit("the server was given no secret")
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, sys.stdin.fileno())
    os.close(null)
    return secret


def main(argv: list[str]) -> None:
    fd, log_file, folder, tools = int(argv[0]), Path(argv[1]), Path(argv[2]), Path(argv[3])
    secret = _given_secret()
    sock = socket.socket(fileno=fd)
    log = _logger(log_file)
    server = _Server(sock.getsockname()[:2], _handler(folder, tools, secret, log), log, bind_and_activate=False)
    server.socket.close()
    server.socket = sock
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    log(f"{_stamp()}  {ready_line(os.getpid())}")
    try:
        server.serve_forever()
    finally:
        sock.close()
