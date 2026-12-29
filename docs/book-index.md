# Basics of Hacking and Cybersecurity — Tool Index

## Chapter 1: Introduction to Cybersecurity
- `openssl` — basic cryptography, key generation, certs
- `ssh` / `scp` / `rsync` — remote access & file transfer
- `whoami`, `ip a` — host identification & addressing

## Chapter 2: Network Scanning and Reconnaissance
- `nmap` — host discovery, port scanning, service/version detection
- `masscan` — fast full‑rate scanning
- `netcat-openbsd` / `socat` — simple TCP connections, banner grabbing
- `dnsutils` / `dig` — DNS enumeration
- `whois` — registration information lookup
- `arp-scan` — layer‑2 discovery on LAN
- `masscan` / `nmap` scripts (`--script`)

## Chapter 3: Web Application Basics
- `burpsuite` — intercepting proxy for HTTP/HTTPS traffic
- `nikto` — web server vulnerability scanner
- `gobuster` / `dirb` — directory/file brute‑forcing
- `sqlmap` — automated SQL injection
- `wpscan` — WordPress security scanning
- `curl` / `wget` — fetch pages & assets
- `jq` — parse JSON responses

## Chapter 4: Password Attacks
- `hydra` — online password brute‑forcing (SSH, FTP, HTTP, etc.)
- `john` / `hashcat` — offline password cracking
- `rtp` — password lists (rockyou.txt, seclists.org)

## Chapter 5: Wireless Security
- `aircrack-ng` — WEP/WPA‑WPA2 cracking, packet capture
- `reaver` — WPS PIN recovery
- `tcpdump` / `tshark` — capture & parse 802.11 frames
- `iwlist` / `iwconfig` — wireless interface config

## Chapter 6: Exploitation Fundamentals
- `metasploit-framework` — exploit & payload delivery framework
- `msfconsole` — interactive console, `search`, `use`, `set`, `run`
- `ncat` / `socat` — reverse shells, listeners
- `proxychains4` — redirect tool traffic through proxy
- `tor` — anonymize outbound connections

## Chapter 7: Forensic Basics
- `wireshark` / `tcpdump` / `tshark` — packet capture & analysis
- `exiftool` — extract metadata from files
- `steghide` / `binwalk` — extract hidden data in images
- `hashcat` / `john` — recover encrypted data

## Chapter 8: Automation and Scripting
- `python3` — general scripting, API interaction
- `pip` — Python package manager (requests, scapy, etc.)
- `bash` — command chaining, control structures
- `tmux` — terminal multiplexing, shared labs

## Chapter 9: Lab Hygiene and Ops
- `git` — version control, tool configs, scripts
- `tree` — visual directory listing
- `htop` / `ps` / `procps` — process inspection
- `strace` / `ltrace` — system & library call tracing
- `lsof` — open files & sockets per process
- `iptables` / `nftables` — firewall rules
- `avahi-daemon` / `avahi-utils` — mDNS/Bonjour for LAN discovery
- `socat` — versatile relay, port forwarding
- `proxychains4` — force TCP through SOCKS5 or HTTP proxy
- `curl` / `wget` — download payloads & tool updates

## Chapter 10: Reporting and Documentation
- `markdown` — documentation format
- `tree` — directory structure listings
- `exiftool` — verify embedded data
- `file` — file type identification