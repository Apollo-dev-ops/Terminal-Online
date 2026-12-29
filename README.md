# Ethical Hacking Lab CLI

A command‑line tool students install on their own Linux machines that connects to a shared terminal server. The server runs in a cheap cloud VM (Oracle Cloud Always Free, Google Cloud free tier, etc.) and supports many concurrent users, each with their own invite code. All sessions share the same filesystem (`/lab`), so students can see each other's files and learn from observing.

## Architecture

- **Client CLI** (`lab`) — a Bun‑based binary students run locally. Handles invite‑code login, one‑off commands, and interactive shells (pty over WebSocket).
- **Server** — Node + `ws` + `node-pty` + `pty` backend that spawns a bash PTY per session and multiplexes I/O over WebSocket. Stores invites + sessions in JSON files under `/data`.
- **Shared workspace** — every session cwd is `/lab`. Files created by one student are visible to all. This enables collaborative learning and demonstration.

## Quick start (self‑host)

1. **Deploy the server** on a cloud VM (see Docker / scripts below).
2. **Create an invite code** (admin):
   ```bash
   docker compose exec lab node dist/server.js invite create --label alice --uses 2 --days 30
   ```
   The output code (e.g. `8GYU-84FB-H68W`) is shown once; give it to a student.
3. **Student login** (on their machine):
   ```bash
   lab login 8GYU-84FB-H68W --server wss://your‑vm‑ip:8080
   ```
4. **Run commands**:
   ```bash
   lab run "nmap -sV 10.0.0.1"
   ```
   or open an interactive shell:
   ```bash
   lab shell
   ```

## Docker / Cloud deployment

### Prerequisites

- A cloud VM running Linux (Oracle Cloud Always Free, Google Cloud `e2-micro`, etc.)
- Docker + Docker Compose v2 installed.

### 1. Prepare the VM

```bash
# As root on the VM
chmod +x scripts/setup-server.sh
./scripts/setup-server.sh
# Log out and back in so the docker group takes effect
```

### 2. Start the lab

```bash
# From the repo root (where docker-compose.yml lives)
docker compose up -d --build
```

The server will be reachable at `http://<VM_IP>:8080` (WS: `ws://<IP>:8080`). Add a TLS reverse‑proxy later (see Caddy).

### 3. Create invites

```bash
docker compose exec lab node dist/server.js invite create --label student1 --uses 2 --days 30
# → Invite code: ABCD-EFGH-IJKL
```

### 4. Students log in and start hacking

```bash
lab login ABCD-EFGH-IJKL --server wss://<VM_IP>:8080
lab run "whoami; ip a"
lab shell          # interactive PTY
lab run "cat /lab/notes.txt"
```

## Client installation

```bash
# From a fresh Linux machine
chmod +x scripts/install-client.sh
./scripts/install-client.sh
# or manual steps:
#   bun install
#   bun run build:bin
#   sudo mv ./lab /usr/local/bin/lab
```

## Supported commands

| Command | Description |
|---|---|
| `lab login <code>` | Authenticate with an invite code; saves session locally. |
| `lab shell` | Open an interactive bash shell in the shared workspace. |
| `lab run "<cmd>"` | Execute a single command and print output. |
| `lab whoami` | Show your label and server URL. |
| `lab logout` | Remove the saved session. |
| `lab --help` / `lab --version` | Help and version. |

## Design notes

- **One shared environment** – all students connect to the same server and share `/lab`. This is intentional for teaching: students can observe each other's commands and files, and the instructor can demonstrate attacks/defences in real time.
- **Invite codes** – limited‑use, time‑bound tokens. Create as many as you need; each code can be single‑use or multi‑use with an expiry.
- **No student‑side database** – the CLI is a thin wrapper; all state lives on the server.
- **Works behind NAT / firewalls** – the WebSocket connection originates from the student machine outward, so no inbound port forwarding is required.
- **Scale** – increase `MAX_SESSIONS` in the server env or add more VMs behind a load balancer. The server code is simple and can run on a 1 GB VM comfortably for a dozen concurrent students.

## License

MIT