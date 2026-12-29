# Design: offline internet sharing + pre-built lab image

## Goal

Many lab computers have no internet. Some do. Goal: every computer gets internet
automatically by sharing from the ones that do. Also ship one pre-built image
that already has the hacking tools the course book uses, so students do not
install anything by hand.

## Part 1 — pre-built lab image

Base image stays `kalilinux/kali-rolling`. Add a toolset that matches the
chapters of "Basics of hacking and cybersecurity":

- Network scanning: nmap, masscan, netcat
- Web testing: burpsuite, nikto, gobuster, dirb, wpscan, sqlmap
- Passwords: hydra, john, hashcat
- Wireless: aircrack-ng, reaver
- Exploitation: metasploit-framework
- Forensics / traffic: wireshark, tcpdump, tshark
- General: git, curl, wget, jq, python3, pip

Also add a book companion file at `/opt/lab/book-index.md`. It maps each book
chapter to the tools and commands used in that chapter. Students read it as a
cheat sheet.

Add a verify script `scripts/verify-tools.sh`. It checks that every required
tool is on PATH and prints OK or a list of missing tools. Run it in the Docker
build so a broken image fails the build.

## Part 2 — mesh agent (`lab-mesh`)

One small program runs on every computer. It has two modes and switches
between them automatically.

### Gateway mode (machine has internet)

- Detects internet by probing a known URL every 30 seconds.
- Runs a SOCKS5 proxy on port 1080, bound to the LAN interface.
- Advertises itself:
  - On the same LAN: via mDNS service `_lab-gw._tcp`.
  - Across networks: by POSTing to the cloud lab server registry at
    `/mesh/gateways` every 60 seconds.
- Stops advertising if internet is lost.

### Client mode (machine has no internet)

- Discovers gateways:
  - On the same LAN: via mDNS.
  - Across networks: by GETting `/mesh/gateways` from the cloud server.
- Picks the best gateway (lowest measured latency; tie-break by load).
- Configures the system to use it:
  - Writes `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` to `/etc/profile.d/lab-mesh.sh`.
  - Writes apt proxy config to `/etc/apt/apt.conf.d/99lab-proxy`.
  - Optionally starts a local transparent redirect (redsocks + iptables) so
    tools that ignore proxy variables still work. This needs root.
- Re-checks every 30 seconds. If the gateway fails, re-discovers and switches.
- If the machine gains internet, it promotes itself to gateway.

### Auto-switch rules

- A machine is a gateway only while its internet probe succeeds.
- A client re-evaluates every 30 seconds.
- Failover target selection prefers gateways with spare capacity.
- Multiple gateways can coexist for redundancy.

### Security

- Gateways require a shared mesh key. The instructor sets it once and
  distributes it with invite codes (or as `MESH_KEY` env var).
- Rate limit gateway proxy connections per client IP.
- Clients only use gateways that present a valid key.

### Cloud registry (added to server)

New endpoints on the existing Node server:

- `POST /mesh/gateways` — register/update a gateway (key required).
- `GET /mesh/gateways` — list live gateways (updated in last 2 minutes).
- Stale entries (no update in 2 minutes) are dropped.

### Integration with the existing CLI

Add `lab mesh` subcommands:

- `lab mesh status` — show mode, gateway in use, latency.
- `lab mesh gateway` — force this machine to be a gateway.
- `lab mesh client` — force client mode.
- `lab mesh off` — disable sharing.

Also add `scripts/setup-client.sh` to install tools + mesh agent + systemd unit
on a bare Ubuntu/Kali machine. And a systemd unit `lab-mesh.service`.

## Part 3 — files to add or change

- `docker/Dockerfile` — add toolset + book index + verify script.
- `scripts/verify-tools.sh` — tool presence check.
- `scripts/setup-client.sh` — bare-metal client setup.
- `mesh/` — new directory with the mesh agent source (Node or Go; TBD).
- `server/src/server.ts` — add `/mesh/gateways` endpoints.
- `src/cli.ts` — add `mesh` subcommands.
- `systemd/lab-mesh.service` — daemon unit.
- `docs/book-index.md` — chapter-to-tool map (copied into image).

## Open questions

1. Mesh agent language: Node (reuses server stack) or Go (single static binary,
   easier to ship). Recommendation: Go for the client agent, Node for the
   registry (already on server).
2. Transparent redirect vs proxy env: start with proxy env (simple, no root
   needed), add transparent redirect as an opt-in flag.
3. Should the cloud registry be public or key-gated? Recommendation: key-gated
   with the mesh key.

## Next steps (after approval)

1. Write the verify script and update the Dockerfile.
2. Add registry endpoints to the server.
3. Build the mesh agent.
4. Add CLI subcommands and setup script.
5. Test on two VMs: one with internet, one without.