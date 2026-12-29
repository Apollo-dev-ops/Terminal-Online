#!/usr/bin/env bash
set -u

# Tools the course book relies on. Missing any of these fails the build.
REQUIRED=(
  nmap masscan netcat-openbsd socat
  burpsuite nikto gobuster dirb wpscan sqlmap
  hydra john hashcat
  aircrack-ng reaver
  metasploit-framework
  wireshark tcpdump tshark
  git curl wget jq python3
  tmux vim nano tree htop
  strace ltrace gdb radare2 binwalk foremost exiftool steghide
  openssl ssh scp rsync
  proxychains4 tor whois dnsutils net-tools iproute2
  iptables traceroute mtr arp-scan enum4linux smbclient ftp telnet
  build-essential gcc make cmake unzip zip tar gzip xz-utils 7zip
  file strings objdump readelf ldd lsof procps psmisc
  openssh-client ca-certificates
)

MISSING=()
for t in "${REQUIRED[@]}"; do
  if ! command -v "$t" >/dev/null 2>&1; then
    # Some tools ship under different names; try common aliases.
    case "$t" in
      netcat-openbsd) command -v nc >/dev/null 2>&1 || MISSING+=("$t") ;;
      7zip) command -v 7z >/dev/null 2>&1 || MISSING+=("$t") ;;
      proxychains4) command -v proxychains >/dev/null 2>&1 || MISSING+=("$t") ;;
      *) MISSING+=("$t") ;;
    esac
  fi
done

if [ ${#MISSING[@]} -eq 0 ]; then
  echo "verify-tools: OK (all required tools present)"
  exit 0
fi

echo "verify-tools: MISSING tools:"
printf '  %s\n' "${MISSING[@]}"
exit 1