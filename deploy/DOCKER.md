# Running the server in Docker

`docker-compose.yml` runs the same server as `deploy/splatoon-nex-go.service`, with the same files and the same user.
Only the packaging changes: if the binary or its container is compromised, delete the container and recreate it.

| | systemd unit | container |
|---|---|---|
| network | host | `network_mode: host` (NAT check on every public IPv4, real client addresses for P2P) |
| user | `splatoon` | `SPLATOON_UID:SPLATOON_GID` (uid and gid of `splatoon`, files are `600`) |
| config | `/opt/splatoon/go/server.json` -> `/opt/splatoon/server.json` | `/opt/splatoon` mounted read-only (the folder, because `set_integrity.py` replaces the file) |
| data, log | `/var/lib/splatoon`, `/var/log/splatoon/nexserver-go.log` | same paths, read-write |
| hardening | `ProtectSystem=strict`, `NoNewPrivileges` | read-only root, no capabilities, `no-new-privileges` |

Caddy stays on the host in front of the HTTP port (`127.0.0.1:60002`), unchanged. With host networking, ufw keeps
deciding which UDP ports are open: Docker publishes nothing.

## Build and run by hand

```sh
export SPLATOON_UID=$(id -u splatoon) SPLATOON_GID=$(id -g splatoon)
docker compose build
docker compose up -d
docker compose logs -f          # the server logs to stderr and to /var/log/splatoon/nexserver-go.log
```

Never run the container and the systemd unit at the same time: they share the database and the ports.

## Switch from the systemd unit, and back

```sh
systemctl disable --now splatoon-nex-go      # the unit file stays, for the way back
docker compose up -d
curl -s http://127.0.0.1:60002/health
```

Back to systemd: `docker compose down`, check that nothing listens on UDP 60000 (`ss -lunp`), then
`systemctl enable --now splatoon-nex-go`.

## Coolify

Before the installer, copy `coolify-ports.yml` to `/data/coolify/source/docker-compose.custom.yml`: Coolify's
dashboard and realtime ports then listen on 127.0.0.1 only.

Right after the installation, stop the server's proxy and set it to **None** (Caddy keeps 80 and 443). With 80 and
443 free, Coolify starts Traefik on its own, also on 8080.

Docker Compose resource from this repository. Coolify does not detect the `${SPLATOON_...}` variables of the compose
file: add `SPLATOON_UID` and `SPLATOON_GID` by hand in its environment variables (and the three test variables for a
trial run). Coolify renames the container: tools find it by its compose service label,
`docker ps --filter label=com.docker.compose.service=splatoon-nex`. Its Stop button removes the container.

Coolify adds `ARG` lines to the Dockerfile; they do not change the binary. A checkout with CRLF line endings (Windows,
`core.autocrlf=true`) gives a binary that differs only in its Go build ID.
