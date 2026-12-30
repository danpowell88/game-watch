# game-watch

Telegram alerts when real players join or leave self-hosted game servers, plus
"server down / back up" alerts and a `sessions.csv` log of every play session.

Image: `ghcr.io/danpowell88/game-watch:latest`, built by GitHub Actions on every push to `main`.

## How it detects players

| mode | used for | how |
|---|---|---|
| `quake` | Quake 3 (ioq3), ET: Legacy, Urban Terror, OpenArena, Xonotic, Jedi Academy/Outcast, Call of Duty 2, MoH:AA (`"prefix": "\\x02"`), Warfork, Unvanquished (`"bot_prefix": "[bot] "`) | UDP `getstatus` (+ `getinfo` to tell bots from humans; set `"getinfo": false` if a server never answers it; `bot_prefix` = bots are named with that tag) |
| `gamespy` | UT2004, UT99 | GameSpy `\status\` / `\players\` query |
| `ravenshield` | Rainbow Six 3: Raven Shield | RVS UDP report query |
| `cs2d` | CS2D | CS2D UDP server query (`bot_prefix` marks bots) |
| `a2s` | Quake Live (and Source/GoldSrc games) | Steam A2S_PLAYER query; names starting with `bot_prefix` (default `(Bot) `) are bots |
| `qstatus` | QuakeWorld (MVDSV), Quake II | UDP `status`; optional `bot_prefix`, or `"bots_ping0": true` to treat ping-0 players as bots |
| `hedgewars` | Hedgewars | logs into the lobby as `nick` (default `PyroLAN-watch`), reads the user list, quits - poll it slowly with `every` |
| `openra` | OpenRA | reads the lobby (`address` = public `ip:port`) from the OpenRA master server list; bots excluded - poll slowly with `every` |
| `logs` | Teeworlds 0.7, Tribes 2 | follows the container's stdout via the Docker socket proxy, `join_rx` / `leave_rx` regexes; for servers whose leave line has only an address (Unreal Tournament 3), `open_rx` and `leave_rx` use a `key` group and joins are paired with the connection that opened |
| `file` | OpenRCT2, Unturned | tails the newest log file in `log_dir` (files ending in `log_ext`, default `.txt`; a truncated file counts as a server restart), `join_rx` / `leave_rx` regexes |

Bots are filtered out, and LAN players showing ping 0 are still counted as humans.
A server counts as down after `DOWN_AFTER_FAILS` consecutive failed polls. For the first `STARTUP_GRACE_SECONDS` after game-watch starts, failures are not counted, so a host reboot (game servers still starting) doesn't send a burst of down alerts.

Who is connected, and how far each log has been read, is saved to `state.json` in `/data`: at once when
somebody joins or leaves, otherwise every `STATE_SAVE_SECONDS`, and when the container is stopped. After a
restart game-watch carries on from there, so joins and leaves that happened in between are still announced
and nobody already on a log-followed server is forgotten. After a gap longer than `RESUME_QUIET_SECONDS` it
catches up without alerts and ends the sessions of players who left at the time of the last save. A saved
state older than `STATE_MAX_AGE_SECONDS` is ignored. When the container of a `logs` / `file` server restarts
or stops, its players are counted as gone.

## Configuration

Mount a folder at `/data` containing `servers.json`; `sessions.csv` and `state.json` are written there.
Copy `servers.example.json` to start. Each entry needs `name`, `mode` and `public_port`
(the port shown in alerts), plus `host`/`port` for query modes or `container`/`log_dir` for log modes.
Optional `"every": N` polls that server only every Nth cycle.
Optional `"mute": ["Name", "Scanner.*"]` (regular expressions, whole name, any case) sends no join/leave alerts for
those names. Names whose last `MUTE_AFTER_VISITS` (default 3, 0 = off) visits within a day were all shorter than
`MUTE_VISIT_MINUTES` (default 4) are muted automatically. Muted visits are still logged and kept in `sessions.csv`.

| env | default | |
|---|---|---|
| `TG_TOKEN` | required | Telegram bot token |
| `TG_CHAT` | required | chat id to post to |
| `PUBLIC_HOST` | empty | address players connect to, shown in join alerts |
| `POLL_SECONDS` | 30 | poll interval |
| `DOWN_AFTER_FAILS` | 4 | failed polls before a down alert |
| `STARTUP_GRACE_SECONDS` | 600 | after start-up, ignore failed polls for this long |
| `DOCKER_PROXY` | `http://gamewatch-proxy:2375` | read-only Docker API: one container list and one events call per poll cycle, plus the logs of `logs`-mode servers |
| `DATA_DIR` | `/data` | config + session log folder |
| `METRICS_PORT` | 9105 | Prometheus `/metrics` port (0 = off) |
| `CONTAINER_STATS_SECONDS` | 60 | how often per-container CPU and memory are read (0 = off) |
| `CGROUP_DIR` | `/host/cgroup/docker` | where the host's cgroup v2 tree for Docker is mounted (read-only). If it exists, CPU and memory are read from its files and the Docker API is not asked for them |
| `NET_STATS_SECONDS` | 300 | with the cgroup mount: how often the network counters are read through the Docker API (0 = never). Without the mount everything comes from the API every `CONTAINER_STATS_SECONDS` |
| `STATE_SAVE_SECONDS` | 300 | longest time between two saves of `state.json` |
| `STATE_MAX_AGE_SECONDS` | 43200 | a saved state older than this is ignored at start-up |
| `RESUME_QUIET_SECONDS` | 600 | after a longer gap than this, catch up without join/leave alerts |

See `docker-compose.example.yml` for a full deployment with the socket proxy.
Keep `servers.json`, `sessions.csv`, `state.json` and the Telegram env file out of git (see `.gitignore`).

## Metrics (Grafana)

`http://game-watch:9105/metrics` is a Prometheus endpoint for Prometheus / VictoriaMetrics:

| metric | |
|---|---|
| `gamewatch_server_up{server,port}` | 1 while the server answers |
| `gamewatch_players{server,port}` | human players online |
| `gamewatch_player_online{server,player}` | 1 while that player is on |
| `gamewatch_player_seconds_total`, `gamewatch_player_sessions_total` `{server,player}` | all-time play time and session count (seeded from `sessions.csv`) |
| `gamewatch_clients`, `gamewatch_max_players`, `gamewatch_server_map{map}` | clients incl. bots, slots and current map (`quake` and `a2s` modes only) |
| `container_cpu_usage_seconds_total`, `container_memory_working_set_bytes`, `container_spec_memory_limit_bytes`, `container_network_*_bytes_total` `{name,network}` | every running container, read through the Docker proxy (needs `CONTAINERS=1`) |

## Image

The image is built on [Chainguard's Python image](https://images.chainguard.dev/directory/image/python/overview): no shell or package manager, non-root by default. It has no time zone database, so mount the host's `/etc/localtime` read-only to get local timestamps; when that file is mounted it is used and any `TZ=Region/City` variable is ignored (it could not be resolved anyway). Run it as a user that can write `/data` and read any mounted log folders.

