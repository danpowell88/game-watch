#!/usr/bin/env python3
"""game-watch: Telegram alerts when real players join/leave the home game servers,
plus server down/up alerts and a sessions.csv usage log.

Query-based servers are polled over their own UDP query protocols. Servers whose
query protocol has no player names (Teeworlds 0.7, OpenRCT2, CS2D) are followed
through their container logs via a read-only docker-socket-proxy."""
import csv, json, os, re, socket, struct, time, urllib.parse, urllib.request
from datetime import datetime

POLL = int(os.environ.get("POLL_SECONDS", "30"))
DOWN_AFTER = int(os.environ.get("DOWN_AFTER_FAILS", "4"))
# no down alerts for this long after game-watch starts (servers are still booting after a host reboot)
STARTUP_GRACE = int(os.environ.get("STARTUP_GRACE_SECONDS", "600"))
STARTED = time.time()
TG_TOKEN = os.environ["TG_TOKEN"]
TG_CHAT = os.environ["TG_CHAT"]
DOCKER = os.environ.get("DOCKER_PROXY", "http://gamewatch-proxy:2375")
DATA = os.environ.get("DATA_DIR", "/data")
PUBLIC = os.environ.get("PUBLIC_HOST", "")  # address players connect to, shown in join alerts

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


def record_session(server, player, start, end):
    new = not os.path.exists(SESS)
    with open(SESS, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["server", "player", "joined", "left", "minutes"])
        w.writerow([server, player, datetime.fromtimestamp(start).isoformat(timespec="seconds"),
                    datetime.fromtimestamp(end).isoformat(timespec="seconds"), round((end - start) / 60, 1)])


def apply(srv, humans, first):
    st = state[srv["name"]]
    now = time.time()
    joined = humans - set(st["players"])
    left = set(st["players"]) - humans
    for p in sorted(joined):
        st["players"][p] = now
        if not first:
            telegram(f"🎮 {p} joined {srv['name']} ({len(humans)} on) — {PUBLIC}:{srv['public_port']}")
            log("join", srv["name"], p)
    for p in sorted(left):
        start = st["players"].pop(p)
        record_session(srv["name"], p, start, now)
        mins = round((now - start) / 60)
        telegram(f"👋 {p} left {srv['name']} after {mins} min ({len(humans)} on)")
        log("leave", srv["name"], p, mins)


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
    for msg in lines:
        for rx in srv.get("join_rx", []):
            m = re.search(rx, msg)
            if m:
                humans.add(clean(m.group("name")))
        for rx in srv.get("leave_rx", []):
            m = re.search(rx, msg)
            if m:
                humans.discard(clean(m.group("name")))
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
        st["log_pos"] = os.path.getsize(newest) if first else 0
    with open(newest, "r", encoding="utf-8", errors="replace") as f:
        f.seek(st["log_pos"])
        lines = f.read().splitlines()
        st["log_pos"] = f.tell()
    apply(srv, match_lines(srv, lines, set(st["players"])), first)


def main():
    for s in SERVERS:
        state[s["name"]] = {"online": True, "fails": 0, "players": {}, "log_since": None}
    names = ", ".join(s["name"] for s in SERVERS)
    log("watching:", names)
    first = True
    cycle = 0
    while True:
        for srv in SERVERS:
            # optional per-server slower polling ("every": N polls), e.g. CS2D flood protection
            if not first and cycle % int(srv.get("every", 1)) != 0:
                continue
            try:
                if srv["mode"] in ("logs", "file"):
                    ok = docker_running(srv["container"])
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
        first = False
        cycle += 1
        time.sleep(POLL)


if __name__ == "__main__":
    main()
