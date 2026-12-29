FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive

# Base toolchain + node for the server.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl gnupg build-essential python3 python3-pip \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# Hacking + general tools the course book uses, plus common Linux tools.
RUN apt-get update && apt-get install -y --no-install-recommends \
    sudo git jq tmux net-tools iproute2 dnsutils whois rsync \
    nmap masscan netcat-openbsd socat \
    burpsuite nikto gobuster dirb wpscan sqlmap \
    hydra john hashcat \
    aircrack-ng reaver \
    metasploit-framework \
    wireshark tcpdump tshark \
    vim nano tree htop \
    strace ltrace gdb radare2 binwalk foremost exiftool steghide \
    openssl openssh-client openssh-server \
    proxychains4 tor \
    iptables traceroute mtr arp-scan enum4linux smbclient ftp telnet \
    gcc make cmake unzip zip tar gzip xz-utils p7zip-full \
    file binutils lsof procps psmisc \
    avahi-daemon avahi-utils \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 -s /bin/bash lab \
    && echo 'lab ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/lab \
    && chmod 440 /etc/sudoers.d/lab \
    && setcap cap_net_raw,cap_net_admin+ep /usr/bin/nmap 2>/dev/null || true

WORKDIR /opt/ehl-server
COPY server/package*.json ./
RUN npm install
COPY server/src ./src
COPY server/tsconfig.json ./
RUN npx tsc -p tsconfig.json

# Book companion index.
COPY docs/book-index.md /opt/lab/book-index.md

RUN mkdir -p /lab /data && chown -R lab:lab /lab /data

ENV DATA_DIR=/data
ENV WORKDIR=/lab
ENV HOME=/home/lab
ENV USER=lab
ENV SHELL_PATH=/bin/bash
ENV MAX_SESSIONS=50
ENV LAB_UID=1000
ENV LAB_GID=1000

# Verify all required tools are present; fail the build if any are missing.
COPY scripts/verify-tools.sh /tmp/verify-tools.sh
RUN chmod +x /tmp/verify-tools.sh && /tmp/verify-tools.sh

EXPOSE 8080
CMD ["node", "dist/server.js"]