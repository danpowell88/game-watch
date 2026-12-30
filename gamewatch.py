#!/usr/bin/env python3
"""game-watch: Telegram alerts when real players join/leave the home game servers,
plus server down/up alerts, a sessions.csv usage log and a Prometheus /metrics endpoint.

Query-based servers are polled over their own UDP query protocols. Servers whose
query protocol has no player names (Teeworlds 0.7, OpenRCT2, CS2D) are followed
through their container logs via a read-only docker-socket-proxy."""
import csv, json, os, re, signal, socket, struct, threading, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

POLL = int(os.environ.get("POLL_SECONDS", "30"))
DOWN_AFTER = int(os.environ.get("DOWN_AFTER_FAILS", "4"))
# no down alerts for this long after game-watch starts (servers are still booting after a host reboot)
STARTUP_GRACE = int(os.environ.get("STARTUP_GRACE_SECONDS", "600"))
MUTE_VISITS = int(os.environ.get("MUTE_AFTER_VISITS", "3"))       # this many short visits in a day = scanner, 0 = off
MUTE_MINUTES = float(os.environ.get("MUTE_VISIT_MINUTES", "4"))   # a visit shorter than this counts as short
STARTED = time.time()
TG_TOKEN = os.environ["TG_TOKEN"]
TG_CHAT = os.environ["TG_CHAT"]
DOCKER = os.environ.get("DOCKER_PROXY", "http://gamewatch-proxy:2375")
DATA = os.environ.get("DATA_DIR", "/data")
PUBLIC = os.environ.get("PUBLIC_HOST", "")  # address players connect to, shown in join alerts
METRICS_PORT = int(os.environ.get("METRICS_PORT", "9105"))  # Prometheus endpoint, 0 = off
STATS_EVERY = int(os.environ.get("CONTAINER_STATS_SECONDS", "60"))  # per-container CPU/RAM, 0 = off
# CPU and memory come straight from the kernel's cgroup files when the host's /sys/fs/cgroup is mounted here
# (read-only). Then the Docker API is only asked for network counters, and only this often (0 = never).
CGROUP = os.environ.get("CGROUP_DIR", "/host/cgroup/docker")
NET_STATS_EVERY = int(os.environ.get("NET_STATS_SECONDS", "300"))
# who is connected and how far each log has been read is saved here, so a restart of game-watch loses nothing
STATE_SAVE = int(os.environ.get("STATE_SAVE_SECONDS", "300"))        # at most this long between saves
STATE_MAX_AGE = int(os.environ.get("STATE_MAX_AGE_SECONDS", "43200"))  # a saved state older than this is ignored
RESUME_QUIET = int(os.environ.get("RESUME_QUIET_SECONDS", "600"))    # after a longer gap, catch up without alerts

# The image has no time zone database, so a TZ=Region/City variable (Unraid adds one) silently means UTC.
# Use the mounted /etc/localtime instead.
if os.path.exists("/etc/localtime") and hasattr(time, "tzset"):
    os.environ["TZ"] = ":/etc/localtime"
    time.tzset()

SERVERS = json.load(open(os.path.join(DATA, "servers.json")))

COLOR = re.compile(r"\^(x[0-9A-Fa-f]{3}|[0-9A-Za-z])")


def clean(name):
    return COLOR.sub("", name).strip()


def log(*a):
    print(datetime.now().strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)


def telegram(text):
    data = urllib.parse.urlencode({"chat_id": TG_CHAT, "text": text, "disable_web_page_preview": "true"}).encode()
    try:
        urllib.request.urlopen(f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage", data, timeout=15).read()
    except Exception as e:
        log("telegram send failed:", type(e).__name__)


def udp(host, port, payload, timeout=3.0, multi=False):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(payload, (host, port))
        out, _ = s.recvfrom(65535)
        if multi:
            s.settimeout(0.4)
            try:
                while True:
                    more, _ = s.recvfrom(65535)
                    out += more
            except socket.timeout:
                pass
        return out
    finally:
        s.close()


# ---- per-protocol player lists: return (set_of_human_names, extra_info) ----
BOTS = {}  # server name -> names seen at ping 0 while getinfo said no ping-0 humans were on


def human_count(srv):
    """Human client count from getinfo: g_humanplayers (ioq3/OA), humans (ET:Legacy), clients-bots (UrT)."""
    try:
        r = udp(srv["host"], srv["port"], b"\xff\xff\xff\xffgetinfo gw", timeout=2).decode("latin-1")
    except OSError:
        return None
    parts = r.split("\n", 1)[-1].split("\\")[1:]
    kv = dict(zip(parts[0::2], parts[1::2]))
    try:
        for k in ("g_humanplayers", "humans"):
            if k in kv:
                return int(kv[k])
        if "bots" in kv and "clients" in kv:
            return int(kv["clients"]) - int(kv["bots"])
    except ValueError:
        pass
    return None


def q_quake(srv):
    """Quake 3 family + Xonotic/DarkPlaces getstatus. Bots report ping 0, but so can LAN humans
    (ioq3 measures ping in whole server frames), so ping-0 players are cross-checked against the
    human count from getinfo. Set "getinfo": false to skip that (DarkPlaces flood-blocks a 2nd query).
    "prefix" (e.g. "\\x02" for MoH:AA) is inserted before "getstatus"; player lines may omit the score.
    "bot_prefix" (e.g. "[bot] " for Unvanquished): names with it are bots, all others humans (no ping check)."""
    pre = srv.get("prefix", "").encode("latin-1").decode("unicode_escape").encode("latin-1")
    r = udp(srv["host"], srv["port"], b"\xff\xff\xff\xff" + pre + b"getstatus")
    lines = r.split(b"\n")[2:]
    humans, zero = set(), set()
    bot_prefix = srv.get("bot_prefix", "")
    for ln in lines:
        m = re.match(rb'^(?:-?\d+ )?(-?\d+) "(.*)"', ln.strip())
        if m:
            name = clean(m.group(2).decode("latin-1"))
            # Xonotic/DarkPlaces lists clients still connecting (and server-list probes) as "unconnected"
            if name and name.lower() != "unconnected":
                if bot_prefix:
                    # bots are named with a fixed tag (Unvanquished "[bot] "): everyone else is human
                    if not name.startswith(bot_prefix):
                        humans.add(name)
                    continue
                (humans if int(m.group(1)) > 0 else zero).add(name)
    if zero and srv.get("getinfo", True):
        n = human_count(srv)
        if n is not None:
            bots = BOTS.setdefault(srv["name"], set())
            gap = n - len(humans)
            cand = zero - bots
            if gap <= 0:
                bots |= zero
            elif len(cand) <= gap:
                humans |= cand
            else:
                # can't tell which unknown ping-0 names are human: keep the ones already tracked
                humans |= cand & set(state.get(srv["name"], {}).get("players", {}))
                log("ambiguous ping-0 players", srv["name"], f"humans={n}", sorted(cand))
    return humans


def q_gamespy(srv):
    """UT99 / UT2004 GameSpy \\players\\. Both servers list only human PlayerPawns/PlayerControllers
    (bots and spectators are never sent); UT99 469 also tags bots ngsecret_N=bot. Ping is NOT used:
    a LAN human can report GETPING 0."""
    r = udp(srv["host"], srv["port"], b"\\players\\", multi=True).decode("latin-1")
    parts = r.split("\\")[1:]
    kv = dict(zip(parts[0::2], parts[1::2]))
    humans = set()
    for k, v in kv.items():
        m = re.match(r"player_(\d+)$", k)
        if m:
            i = m.group(1)
            if kv.get(f"ngsecret_{i}", "").lower() == "bot":
                continue
            humans.add(clean(v))
    return humans


def q_ravenshield(srv):
    """Ravenshield beacon REPORT: \xb6L1 holds '/'-separated player names."""
    r = udp(srv["host"], srv["port"], b"REPORT").decode("latin-1")
    fields = {}
    for chunk in r.split("\xb6")[1:]:
        key, _, val = chunk.partition(" ")
        fields[key] = val.strip()
    names = [n.strip() for n in fields.get("L1", "").split("/") if n.strip()]
    return set(names)


def q_alive_udp(srv):
    """Liveness only (used alongside log-following)."""
    return None


def q_cs2d(srv):
    """CS2D serverinfo + player list (protocol as implemented by GameDig). Bots carry bot_prefix."""
    req = b"\x01\x00\xfb\x01\xf5\x03\xfb\x05"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    data = None
    try:
        # ONE request per poll: CS2D's flood protection bans a source sending repeated queries
        # ("seems to be a hacker (flooding). Ignoring all future packets (600 sec)").
        for _ in range(1):
            s.sendto(req, (srv["host"], srv["port"]))
            try:
                while True:
                    r, _ = s.recvfrom(65535)
                    if r[:4] == b"\x01\x00\xfb\x01":
                        data = r
                        break
            except socket.timeout:
                pass
            if data:
                break
    finally:
        s.close()
    if not data:
        raise TimeoutError("no cs2d reply")
    i = 4
    flags = data[i]; i += 1

    def pstr():
        nonlocal i
        n = data[i]; i += 1
        v = data[i:i + n].decode("latin-1"); i += n
        return v

    pstr(); pstr()              # server name, map
    i += 2                      # numplayers, maxplayers
    if flags & 32:
        i += 1                  # gamemode
    i += 4                      # numbots, flags2, player-list header (2)
    count = data[i]; i += 1
    humans = set()
    prefix = srv.get("bot_prefix", "[b]")
    for _ in range(count):
        i += 1                  # id
        n = pstr()
        i += 9                  # team, score, deaths
        if not n.startswith(prefix):
            humans.add(clean(n))
    return humans


def q_a2s(srv):
    """Steam A2S_PLAYER (Quake Live, Source/GoldSrc). A2S lists bots like players, so names starting
    with "bot_prefix" (default "(Bot) ", Quake Live's tag) are skipped."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    addr = (srv["host"], srv["port"])
    try:
        s.sendto(b"\xff\xff\xff\xffU\xff\xff\xff\xff", addr)
        r, _ = s.recvfrom(65535)
        if r[4:5] == b"A":  # challenge: repeat the request with it
            s.sendto(b"\xff\xff\xff\xffU" + r[5:9], addr)
            r, _ = s.recvfrom(65535)
    finally:
        s.close()
    if r[4:5] != b"D":
        raise ValueError("unexpected A2S reply")
    count, i, humans = r[5], 6, set()
    prefix = srv.get("bot_prefix", "(Bot) ")
    for _ in range(count):
        i += 1                              # index
        end = r.index(b"\x00", i)
        name = r[i:end].decode("utf-8", "replace")
        i = end + 1 + 8                     # score (int32) + duration (float)
        if name and not (prefix and name.startswith(prefix)):
            humans.add(clean(name))
    return humans


def q_qstatus(srv):
    """QuakeWorld (mvdsv) and Quake 2 "status": serverinfo line, then one line per player.
    QW:  userid frags time ping "name" "skin" top bottom      Q2:  score ping "name"
    Bots are skipped by "bot_prefix" (optional) or ping 0 when "bots_ping0" is true."""
    r = udp(srv["host"], srv["port"], b"\xff\xff\xff\xffstatus\n").decode("latin-1")
    humans = set()
    prefix = srv.get("bot_prefix")
    for ln in r.split("\n")[1:]:
        m = (re.match(r'^-?\d+ -?\d+ -?\d+ (-?\d+) "(.*?)"', ln.strip())
             or re.match(r'^-?\d+ (-?\d+) "(.*?)"', ln.strip()))
        if not m:
            continue
        ping, name = int(m.group(1)), clean(m.group(2))
        if not name or (prefix and name.startswith(prefix)) or (srv.get("bots_ping0") and ping == 0):
            continue
        humans.add(name)
    return humans


def q_hedgewars(srv):
    """Hedgewars lobby: log in with a watcher nick, read the nick list from LOBBY:JOINED, quit.
    The server logs nothing about clients, so this is the only way to see who is on. Poll slowly
    ("every") so the watcher's own join/leave rarely shows up in the lobby."""
    me = srv.get("nick", "PyroLAN-watch")
    s = socket.create_connection((srv["host"], srv["port"]), timeout=5)
    buf = b""
    try:
        s.sendall(f"NICK\n{me}\n\nPROTO\n{srv.get('proto', 60)}\n\n".encode())
        s.settimeout(2)
        try:
            # after login the server sends LOBBY:JOINED (possibly split over several messages), then
            # SERVER_MESSAGE and ROOMS: read until ROOMS so the whole nick list is in
            while b"\n\nROOMS\n" not in buf and not buf.startswith(b"ROOMS\n") and b"BYE\n" not in buf:
                d = s.recv(65535)
                if not d:
                    break
                buf += d
        except socket.timeout:
            pass
        s.sendall(b"QUIT\nwatcher\n\n")
    finally:
        s.close()
    if b"CONNECTED" not in buf:
        raise ValueError("no hedgewars greeting")
    humans = set()
    for msg in buf.decode("utf-8", "replace").split("\n\n"):
        parts = msg.split("\n")
        if parts[0] == "LOBBY:JOINED":
            humans |= {clean(n) for n in parts[1:] if n and n != me}
    return humans


def q_openra(srv):
    """OpenRA has no direct query protocol: read our lobby from the master server's game list
    (players are listed per lobby, with an isbot flag). "address" is the public ip:port."""
    req = urllib.request.Request(srv.get("master", "https://master.openra.net/games?protocol=2&type=json"),
                                 headers={"User-Agent": "game-watch"})
    games = json.load(urllib.request.urlopen(req, timeout=20))
    for g in games:
        if g.get("address") == srv["address"]:
            return {clean(c["name"]) for c in g.get("clients", []) if not c.get("isbot") and c.get("name")}
    raise ValueError("not on the OpenRA master list")


QUERY = {"quake": q_quake, "gamespy": q_gamespy, "ravenshield": q_ravenshield, "cs2d": q_cs2d,
         "a2s": q_a2s, "qstatus": q_qstatus, "hedgewars": q_hedgewars, "openra": q_openra}


# ---- docker log following (via read-only proxy) ----
def docker_get(path):
    return urllib.request.urlopen(DOCKER + path, timeout=15).read()


def docker_running(container):
    try:
        return json.loads(docker_get(f"/containers/{container}/json"))["State"]["Running"]
    except Exception:
        return False


def docker_running_set():
    """Names of all running containers: one call for the whole cycle instead of one inspect per server."""
    return {n.lstrip("/") for c in json.loads(docker_get("/containers/json")) for n in c.get("Names", [])}


def docker_events(since, until):
    """Container start/die events between two times: {container name: [(action, unix time), ...]}."""
    flt = urllib.parse.quote(json.dumps({"type": ["container"], "event": ["start", "die"]}))
    raw = docker_get(f"/events?since={int(since)}&until={int(until) + 1}&filters={flt}")
    out = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        name = ((e.get("Actor") or {}).get("Attributes") or {}).get("name")
        if name:
            out.setdefault(name, []).append((e.get("Action") or e.get("status") or "", int(e.get("time") or 0)))
    return out


def docker_logs_since(container, since):
    raw = docker_get(f"/containers/{container}/logs?stdout=1&stderr=1&timestamps=1&since={since}")
    out, i = [], 0
    # multiplexed stream: 8-byte header per frame (non-TTY containers)
    if raw[:1] in (b"\x01", b"\x02") and len(raw) >= 8:
        while i + 8 <= len(raw):
            size = struct.unpack(">I", raw[i + 4:i + 8])[0]
            out.append(raw[i + 8:i + 8 + size])
            i += 8 + size
        text = b"".join(out)
    else:
        text = raw
    return text.decode("utf-8", "replace").splitlines()


# ---- state + notifications ----
state = {}  # name -> dict(online, fails, players{name: since}, log_since)
SESS = os.path.join(DATA, "sessions.csv")


TOTALS = {}  # (server, player) -> [seconds, sessions], seeded from sessions.csv

STATE_FILE = os.path.join(DATA, "state.json")
PERSIST = ("players", "log_since", "log_file", "log_pos", "pending_keys", "keys")
RESUME = {"saved_at": None, "quiet": False}   # set by load_state(); "quiet" = catch up without alerts
_saved = {"sig": None, "at": 0.0}


def _signature():
    return json.dumps({n: [sorted(s.get("players", {})), s.get("keys", {}), s.get("pending_keys", [])]
                       for n, s in state.items()}, sort_keys=True)


def save_state(force=False):
    """Written when somebody joins or leaves, and otherwise every STATE_SAVE seconds (log positions)."""
    now = time.time()
    try:
        sig = _signature()
        if not force and sig == _saved["sig"] and now - _saved["at"] < STATE_SAVE:
            return
        data = {"saved_at": now, "servers": {n: {k: s[k] for k in PERSIST if k in s} for n, s in state.items()}}
        tmp = STATE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, STATE_FILE)
        _saved["sig"], _saved["at"] = sig, now
    except (OSError, RuntimeError, TypeError, ValueError) as e:
        log("could not save state:", type(e).__name__)


def load_state():
    """Restore who was connected and the log positions from the last run."""
    try:
        with open(STATE_FILE) as f:
            data = json.load(f)
        saved_at = float(data["saved_at"])
        servers = data["servers"]
    except (OSError, ValueError, KeyError, TypeError):
        return
    age = time.time() - saved_at
    if age < 0 or age > STATE_MAX_AGE:
        log(f"saved state is {age / 3600:.1f} h old: ignored")
        return
    n = 0
    for name, saved in servers.items():
        st = state.get(name)
        if st is None or not isinstance(saved, dict):
            continue
        for k in PERSIST:
            if k in saved:
                st[k] = saved[k]
        st["players"] = {p: float(t) for p, t in (st.get("players") or {}).items()}
        n += len(st["players"])
    RESUME["saved_at"], RESUME["quiet"] = saved_at, age > RESUME_QUIET
    log(f"restored state saved {age / 60:.1f} min ago: {n} player(s) were on"
        + (" (catching up without alerts)" if RESUME["quiet"] else ""))


def load_totals():
    try:
        with open(SESS, newline="") as f:
            for row in csv.DictReader(f):
                t = TOTALS.setdefault((row["server"], row["player"]), [0.0, 0])
                t[0] += float(row["minutes"] or 0) * 60
                t[1] += 1
    except (OSError, KeyError, ValueError) as e:
        if os.path.exists(SESS):
            log("could not read sessions.csv totals:", type(e).__name__)


def record_session(server, player, start, end):
    t = TOTALS.setdefault((server, player), [0.0, 0])
    t[0] += end - start
    t[1] += 1
    new = not os.path.exists(SESS)
    with open(SESS, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["server", "player", "joined", "left", "minutes"])
        w.writerow([server, player, datetime.fromtimestamp(start).isoformat(timespec="seconds"),
                    datetime.fromtimestamp(end).isoformat(timespec="seconds"), round((end - start) / 60, 1)])


RECENT = {}  # (server, player) -> [(end, minutes), ...] of the last day, seeded from sessions.csv


def remember_visit(server, player, end, minutes):
    visits = RECENT.setdefault((server, player), [])
    visits.append((end, minutes))
    del visits[:-MUTE_VISITS or None]


def load_recent():
    if not MUTE_VISITS or not os.path.exists(SESS):
        return
    try:
        with open(SESS, newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                end = datetime.fromisoformat(r["left"]).timestamp()
                if time.time() - end < 86400:
                    remember_visit(r["server"], r["player"], end, float(r["minutes"]))
    except Exception as e:
        log("could not read recent sessions:", type(e).__name__)


def muted(srv, player):
    """No join/leave alerts for scanners and test clients: names matching a "mute" pattern of the server, and
    names whose last MUTE_VISITS visits within a day were all shorter than MUTE_MINUTES."""
    if any(re.fullmatch(p, player, re.I) for p in srv.get("mute", [])):
        return True
    if not MUTE_VISITS:
        return False
    visits = [m for end, m in RECENT.get((srv["name"], player), []) if time.time() - end < 86400]
    return len(visits) >= MUTE_VISITS and max(visits) < MUTE_MINUTES


def apply(srv, humans, first):
    st = state[srv["name"]]
    now = time.time()
    joined = humans - set(st["players"])
    left = set(st["players"]) - humans
    for p in sorted(joined):
        st["players"][p] = now
        if not first:
            quiet = muted(srv, p)
            if not quiet:
                telegram(f"🎮 {p} joined {srv['name']} ({len(humans)} on) — {PUBLIC}:{srv['public_port']}")
            log("join", srv["name"], p, "(muted)" if quiet else "")
    for p in sorted(left):
        start = st["players"].pop(p)
        if first and RESUME["quiet"] and RESUME["saved_at"]:
            # left while game-watch was not running: the session ends when they were last seen, no alert
            end = max(RESUME["saved_at"], start)
            record_session(srv["name"], p, start, end)
            log("leave (while not running)", srv["name"], p, round((end - start) / 60))
            continue
        quiet = muted(srv, p)
        record_session(srv["name"], p, start, now)
        remember_visit(srv["name"], p, now, (now - start) / 60)
        mins = round((now - start) / 60)
        if not quiet:
            telegram(f"👋 {p} left {srv['name']} after {mins} min ({len(humans)} on)")
        log("leave", srv["name"], p, mins, "(muted)" if quiet else "")


def mark(srv, ok):
    st = state[srv["name"]]
    if ok:
        if not st["online"] and st["fails"] >= DOWN_AFTER:
            telegram(f"✅ {srv['name']} is back up")
        st["online"], st["fails"] = True, 0
    else:
        if time.time() - STARTED < STARTUP_GRACE:
            return  # still in the startup grace period: failures don't count yet
        st["fails"] += 1
        if st["fails"] == DOWN_AFTER:
            st["online"] = False
            telegram(f"⚠️ {srv['name']} is not responding ({DOWN_AFTER * POLL // 60} min)")
            for p in list(st["players"]):
                record_session(srv["name"], p, st["players"].pop(p), time.time())


def match_lines(srv, lines, humans):
    """join_rx / leave_rx carry a "name" group. Where the leave line has no name (Unreal Engine 3 logs only
    the address), "open_rx" and leave_rx carry a "key" group instead: each join is paired with the oldest
    connection opened and not yet joined, and a leave by key removes whoever joined on it."""
    st = state[srv["name"]]
    pending, keys = st.setdefault("pending_keys", []), st.setdefault("keys", {})
    for msg in lines:
        for rx in srv.get("open_rx", []):
            m = re.search(rx, msg)
            if m and m.group("key") not in pending:
                pending.append(m.group("key"))
                del pending[:-32]
        for rx in srv.get("join_rx", []):
            m = re.search(rx, msg)
            if m:
                name = clean(m.group("name"))
                humans.add(name)
                if pending:
                    keys[pending.pop(0)] = name
        for rx in srv.get("leave_rx", []):
            m = re.search(rx, msg)
            if m:
                g = m.groupdict()
                if g.get("key") is not None:
                    if g["key"] in pending:
                        pending.remove(g["key"])
                    name = keys.pop(g["key"], None)
                    if name is not None and name not in keys.values():
                        humans.discard(name)
                elif g.get("name") is not None:
                    humans.discard(clean(g["name"]))
    return humans


def poll_logs(srv, first):
    """Container stdout via the read-only docker proxy (Teeworlds)."""
    st = state[srv["name"]]
    since = st.get("log_since") or int(time.time())
    lines = docker_logs_since(srv["container"], since)
    st["log_since"] = int(time.time())
    lines = [ln.split(" ", 1)[1] if ln[:4].isdigit() else ln for ln in lines]
    apply(srv, match_lines(srv, lines, set(st["players"])), first)


def poll_file(srv, first):
    """Newest file ending in srv['log_ext'] (default .txt) under srv['log_dir'].
    OpenRCT2 writes joins to user-data/serverlogs/<server>/*.txt; Unturned rewrites Logs/Server_<id>.log on each start."""
    st = state[srv["name"]]
    ext = srv.get("log_ext", ".txt")
    files = [os.path.join(d, f) for d, _, fs in os.walk(srv["log_dir"]) for f in fs if f.endswith(ext)]
    if not files:
        return
    newest = max(files, key=os.path.getmtime)
    if st.get("log_file") == newest and os.path.getsize(newest) < st.get("log_pos", 0):
        # same file name but truncated/rewritten (server restarted): start over from the top
        apply(srv, set(), first)
        st["log_pos"] = 0
    if st.get("log_file") != newest:
        # new server log (server restarted): everyone from the old session is gone
        if st.get("log_file") is not None:
            apply(srv, set(), first)
        st["log_file"] = newest
        st["log_pos"] = os.path.getsize(newest) if (first and RESUME["saved_at"] is None) else 0
    with open(newest, "r", encoding="utf-8", errors="replace") as f:
        f.seek(st["log_pos"])
        lines = f.read().splitlines()
        st["log_pos"] = f.tell()
    apply(srv, match_lines(srv, lines, set(st["players"])), first)


# ---- Prometheus metrics (for Grafana) ----
INFO = {}        # server name -> dict(map, clients, max) from getinfo / A2S_INFO, where the protocol has it
CONTAINERS = []  # (name, network, cpu_seconds, mem_bytes, mem_limit, rx_bytes, tx_bytes)
LAST_CYCLE = [0.0, 0.0]  # finished at, seconds taken


def info_quake(srv):
    r = udp(srv["host"], srv["port"], b"\xff\xff\xff\xffgetinfo gw", timeout=2).decode("latin-1")
    parts = r.split("\n", 1)[-1].split("\\")[1:]
    kv = dict(zip(parts[0::2], parts[1::2]))
    return {"map": kv.get("mapname", ""), "clients": int(kv.get("clients", 0)),
            "max": int(kv.get("sv_maxclients", 0))}


def info_a2s(srv):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    addr, req = (srv["host"], srv["port"]), b"\xff\xff\xff\xffTSource Engine Query\x00"
    try:
        s.sendto(req, addr)
        r, _ = s.recvfrom(65535)
        if r[4:5] == b"A":
            s.sendto(req + r[5:9], addr)
            r, _ = s.recvfrom(65535)
    finally:
        s.close()
    if r[4:5] != b"I":
        raise ValueError("unexpected A2S_INFO reply")
    f = r[6:].split(b"\x00", 4)   # name, map, folder, game, rest
    rest = f[4]                   # appid(2) players max bots ...
    return {"map": f[1].decode("utf-8", "replace"), "clients": rest[2], "max": rest[3]}


def info_loop():
    """Map / client count / slots for the protocols that report them. Slow and separate from the alert loop."""
    while True:
        for srv in SERVERS:
            fn = {"quake": info_quake, "a2s": info_a2s}.get(srv["mode"])
            if not fn or not srv.get("getinfo", True):
                continue
            try:
                INFO[srv["name"]] = fn(srv)
            except Exception:
                INFO.pop(srv["name"], None)
        time.sleep(60)


def container_stat(c):
    name = c["Names"][0].lstrip("/")
    st = json.loads(docker_get(f"/containers/{c['Id']}/stats?stream=false&one-shot=true"))
    mem = st.get("memory_stats", {})
    nets = (st.get("networks") or {}).values()
    return (name, sorted(c["NetworkSettings"]["Networks"])[0] if c["NetworkSettings"]["Networks"] else "",
            st["cpu_stats"]["cpu_usage"]["total_usage"] / 1e9,
            max(mem.get("usage", 0) - mem.get("stats", {}).get("inactive_file", 0), 0), mem.get("limit", 0),
            sum(n.get("rx_bytes", 0) for n in nets), sum(n.get("tx_bytes", 0) for n in nets))


def host_memory():
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError):
        pass
    return 0


def cgroup_stat(cid):
    """(cpu seconds, working-set bytes, limit bytes) from the container's cgroup v2 files: no Docker API call."""
    base = os.path.join(CGROUP, cid)
    cpu = 0.0
    with open(os.path.join(base, "cpu.stat")) as f:
        for line in f:
            if line.startswith("usage_usec "):
                cpu = int(line.split()[1]) / 1e6
                break
    with open(os.path.join(base, "memory.current")) as f:
        cur = int(f.read())
    inactive = 0
    with open(os.path.join(base, "memory.stat")) as f:
        for line in f:
            if line.startswith("inactive_file "):
                inactive = int(line.split()[1])
                break
    with open(os.path.join(base, "memory.max")) as f:
        lim = f.read().strip()
    return cpu, max(cur - inactive, 0), (host_memory() if lim == "max" else int(lim))


def stats_loop():
    """CPU / memory / network of every running container.
    With the host's cgroup tree mounted, CPU and memory are read from files every STATS_EVERY seconds and the
    Docker API is only used for the network counters, every NET_STATS_EVERY seconds. Without the mount,
    everything comes from the Docker API every STATS_EVERY seconds (the old behaviour)."""
    global CONTAINERS
    pool = ThreadPoolExecutor(8)
    use_cg = os.path.isdir(CGROUP)
    log("container stats:", "cgroup files + network every %d s" % NET_STATS_EVERY if use_cg else "Docker API")
    net, last_net = {}, 0.0

    def one(c):
        try:
            return container_stat(c)
        except Exception:
            return None
    while True:
        t0 = time.time()
        try:
            cs = json.loads(docker_get("/containers/json"))
            if not use_cg:
                CONTAINERS = [r for r in pool.map(one, cs) if r]
            else:
                if NET_STATS_EVERY and t0 - last_net >= NET_STATS_EVERY:
                    net = {r[0]: (r[5], r[6]) for r in pool.map(one, cs) if r}
                    last_net = t0
                rows = []
                for c in cs:
                    name = c["Names"][0].lstrip("/")
                    try:
                        cpu, mem, lim = cgroup_stat(c["Id"])
                    except (OSError, ValueError):
                        continue
                    nets = c["NetworkSettings"]["Networks"]
                    rx, tx = net.get(name, (None, None))
                    rows.append((name, sorted(nets)[0] if nets else "", cpu, mem, lim, rx, tx))
                CONTAINERS = rows
        except Exception as e:
            log("container stats failed:", type(e).__name__)
        time.sleep(max(5, STATS_EVERY - (time.time() - t0)))


def esc(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render_metrics():
    now = time.time()
    out = []

    def metric(name, kind, help_, rows):
        out.append(f"# HELP {name} {help_}\n# TYPE {name} {kind}")
        for labels, value in rows:
            lab = ",".join(f'{k}="{esc(v)}"' for k, v in labels.items())
            out.append(f"{name}{{{lab}}} {value}" if lab else f"{name} {value}")

    snap = [(s, dict(state.get(s["name"], {}).get("players", {})), state.get(s["name"], {}).get("online", True))
            for s in SERVERS]
    base = {s["name"]: {"server": s["name"], "port": s.get("public_port", "")} for s in SERVERS}
    metric("gamewatch_server_up", "gauge", "1 if the server answered its last polls",
           [(base[s["name"]], int(up)) for s, _, up in snap])
    metric("gamewatch_players", "gauge", "Human players online",
           [(base[s["name"]], len(pl)) for s, pl, _ in snap])
    metric("gamewatch_player_online", "gauge", "1 while this player is on this server",
           [({"server": s["name"], "player": p}, 1) for s, pl, _ in snap for p in sorted(pl)])
    live = {(s["name"], p): now - since for s, pl, _ in snap for p, since in pl.items()}
    keys = sorted(set(TOTALS) | set(live))
    metric("gamewatch_player_seconds_total", "counter", "Play time per player and server (all time)",
           [({"server": k[0], "player": k[1]}, round(TOTALS.get(k, [0, 0])[0] + live.get(k, 0), 1)) for k in keys])
    metric("gamewatch_player_sessions_total", "counter", "Finished play sessions per player and server",
           [({"server": k[0], "player": k[1]}, TOTALS[k][1]) for k in sorted(TOTALS)])
    info = dict(INFO)
    metric("gamewatch_clients", "gauge", "Clients including bots, where the query protocol reports it",
           [({"server": n}, i["clients"]) for n, i in sorted(info.items())])
    metric("gamewatch_max_players", "gauge", "Player slots, where the query protocol reports it",
           [({"server": n}, i["max"]) for n, i in sorted(info.items()) if i["max"]])
    metric("gamewatch_server_map", "gauge", "Current map (as a label)",
           [({"server": n, "map": i["map"]}, 1) for n, i in sorted(info.items()) if i["map"]])
    metric("gamewatch_last_cycle_timestamp_seconds", "gauge", "When the last full poll cycle finished",
           [({}, round(LAST_CYCLE[0], 1))])
    metric("gamewatch_cycle_seconds", "gauge", "How long the last poll cycle took", [({}, round(LAST_CYCLE[1], 2))])
    cs = list(CONTAINERS)
    lab = lambda c: {"name": c[0], "network": c[1]}
    metric("container_cpu_usage_seconds_total", "counter", "CPU time used by the container", [(lab(c), round(c[2], 3)) for c in cs])
    metric("container_memory_working_set_bytes", "gauge", "Memory in use (without reclaimable file cache)", [(lab(c), c[3]) for c in cs])
    metric("container_spec_memory_limit_bytes", "gauge", "Memory limit", [(lab(c), c[4]) for c in cs])
    metric("container_network_receive_bytes_total", "counter", "Bytes received",
           [(lab(c), c[5]) for c in cs if c[5] is not None])
    metric("container_network_transmit_bytes_total", "counter", "Bytes sent",
           [(lab(c), c[6]) for c in cs if c[6] is not None])
    return ("\n".join(out) + "\n").encode()


class Metrics(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split("?")[0] != "/metrics":
            self.send_error(404)
            return
        try:
            body = render_metrics()
        except Exception as e:   # the alert loop may be changing state mid-read: the next scrape will be fine
            self.send_error(503, type(e).__name__)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def start_metrics():
    if not METRICS_PORT:
        return
    load_totals()
    threading.Thread(target=ThreadingHTTPServer(("", METRICS_PORT), Metrics).serve_forever, daemon=True).start()
    threading.Thread(target=info_loop, daemon=True).start()
    if STATS_EVERY:
        threading.Thread(target=stats_loop, daemon=True).start()
    log(f"metrics on :{METRICS_PORT}/metrics")


def on_term(signum, frame):
    save_state(force=True)
    log("stopping (state saved)")
    os._exit(0)


def main():
    for s in SERVERS:
        state[s["name"]] = {"online": True, "fails": 0, "players": {}, "log_since": None}
    names = ", ".join(s["name"] for s in SERVERS)
    log("watching:", names)
    load_state()
    load_recent()
    signal.signal(signal.SIGTERM, on_term)
    start_metrics()
    # After a short restart, carry on as if nothing happened (joins and leaves since the save are announced).
    # After a long gap, or with no saved state, the first cycle only takes stock.
    first = RESUME["saved_at"] is None or RESUME["quiet"]
    cycle = 0
    ev_since = RESUME["saved_at"]     # container restarts are looked up from here on
    use_events = True
    while True:
        t0 = time.time()
        # one list call (and one events call) for all log-following servers
        running, events = None, {}
        try:
            running = docker_running_set()
            if use_events and ev_since is not None:
                try:
                    events = docker_events(ev_since, t0)
                except Exception as e:
                    use_events = False
                    log("docker events not available, container restarts are not detected:", type(e).__name__)
            ev_since = t0
        except Exception as e:
            log("docker list failed:", type(e).__name__)
        for srv in SERVERS:
            # optional per-server slower polling ("every": N polls), e.g. CS2D flood protection
            if not first and cycle % int(srv.get("every", 1)) != 0:
                continue
            try:
                if srv["mode"] in ("logs", "file"):
                    ok = (srv["container"] in running) if running is not None else docker_running(srv["container"])
                    starts = [t for a, t in events.get(srv["container"], []) if a == "start"]
                    if starts or (not ok and state[srv["name"]]["players"]):
                        # the server restarted or stopped: whoever was on is gone
                        apply(srv, set(), first)
                        state[srv["name"]].pop("pending_keys", None)
                        state[srv["name"]].pop("keys", None)
                        if starts and srv["mode"] == "logs":
                            state[srv["name"]]["log_since"] = max(starts)   # only read the new run's lines
                    if ok:
                        (poll_logs if srv["mode"] == "logs" else poll_file)(srv, first)
                    mark(srv, ok)
                else:
                    humans = QUERY[srv["mode"]](srv)
                    mark(srv, True)
                    apply(srv, humans, first)
            except Exception as e:
                if srv["mode"] not in ("logs", "file"):
                    mark(srv, False)
                log("poll error", srv["name"], type(e).__name__, str(e)[:120])
        LAST_CYCLE[:] = [time.time(), time.time() - t0]
        if first:
            RESUME["quiet"] = False
        first = False
        cycle += 1
        save_state()
        time.sleep(POLL)


if __name__ == "__main__":
    main()
