package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Config struct {
	Key       string
	ServerURL string
	ProxyPort int
	UDPPort   int
	Interval  int
	UserMode  bool
	statusFile string
	pidFile    string
	keyFile    string
}

func defaultStatusFile() string {
	if os.Geteuid() == 0 {
		return "/var/run/lab-mesh.status"
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".lab-mesh", "status.json")
}

func defaultPidFile() string {
	if os.Geteuid() == 0 {
		return "/var/run/lab-mesh.pid"
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".lab-mesh", "lab-mesh.pid")
}

func defaultKeyFile() string {
	if os.Geteuid() == 0 {
		return "/etc/lab-mesh.key"
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".lab-mesh", "key")
}

func LoadConfig() Config {
	c := Config{
		ProxyPort:  1080,
		UDPPort:    7331,
		Interval:   30,
		UserMode:   false,
		statusFile: defaultStatusFile(),
		pidFile:    defaultPidFile(),
		keyFile:    defaultKeyFile(),
	}
	if v := os.Getenv("MESH_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.ProxyPort = n
		}
	}
	if v := os.Getenv("MESH_DISCOVERY_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.UDPPort = n
		}
	}
	if v := os.Getenv("MESH_INTERVAL"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.Interval = n
		}
	}
	if k := os.Getenv("MESH_KEY"); k != "" {
		c.Key = k
	} else if data, err := os.ReadFile(c.keyFile); err == nil {
		c.Key = strings.TrimSpace(string(data))
	}
	if s := os.Getenv("EHL_SERVER"); s != "" {
		c.ServerURL = s
		c.ServerURL = replacePrefix(c.ServerURL, "wss://", "https://")
		c.ServerURL = replacePrefix(c.ServerURL, "ws://", "http://")
		c.ServerURL = trimTrailingSlash(c.ServerURL)
	}
	return c
}

func replacePrefix(s, old, new string) string {
	if len(s) >= len(old) && s[:len(old)] == old {
		return new + s[len(old):]
	}
	return s
}

func trimTrailingSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

func ensureDir(p string) {
	_ = os.MkdirAll(filepath.Dir(p), 0755)
}

func hasInternet() bool {
	if os.Getenv("MESH_FORCE_OFFLINE") == "1" {
		return false
	}
	urls := []string{
		"http://detectportal.firefox.com/success.txt",
		"http://1.1.1.1",
		"http://8.8.8.8",
	}
	client := &http.Client{Timeout: 5 * time.Second}
	for _, u := range urls {
		resp, err := client.Get(u)
		if err != nil {
			continue
		}
		io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			return true
		}
	}
	return false
}

func writeStatus(c Config, s statusData) {
	ensureDir(c.statusFile)
	data, _ := json.Marshal(s)
	os.WriteFile(c.statusFile, data, 0644)
}

type statusData struct {
	Mode       string `json:"mode"`
	Gateway    string `json:"gateway"`
	Latency    string `json:"latency"`
	UpdatedAt  int64  `json:"updated_at"`
	LastError  string `json:"last_error"`
}

func readStatus(c Config) statusData {
	data, err := os.ReadFile(c.statusFile)
	if err != nil {
		return statusData{Mode: "offline"}
	}
	var s statusData
	_ = json.Unmarshal(data, &s)
	return s
}

// ---------- SOCKS5 proxy ----------

const (
	socksVer5  = 0x05
	cmdConnect = 0x01
	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04
)

func handleSOCKS5Conn(conn net.Conn, requireAuth bool, meshKey string) {
	defer conn.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}
	if hdr[0] != socksVer5 {
		return
	}
	nmethods := int(hdr[1])
	methods := make([]byte, nmethods)
	if nmethods > 0 {
		if _, err := io.ReadFull(conn, methods); err != nil {
			return
		}
	}
	_ = methods
	var selected uint8
	if !requireAuth || meshKey == "" {
		selected = 0
	} else {
		selected = 2
	}
	conn.Write([]byte{socksVer5, selected})
	if selected == 2 {
		b2 := make([]byte, 1)
		if n, err := io.ReadFull(conn, b2); err != nil || n < 1 {
			return
		}
		userLen := int(b2[0])
		userBuf := make([]byte, userLen)
		if n, err := io.ReadFull(conn, userBuf); err != nil || n < userLen {
			return
		}
		b3 := make([]byte, 1)
		if n, err := io.ReadFull(conn, b3); err != nil || n < 1 {
			return
		}
		passLen := int(b3[0])
		passBuf := make([]byte, passLen)
		if n, err := io.ReadFull(conn, passBuf); err != nil || n < passLen {
			return
		}
		pass := string(passBuf)
		if !hmac.Equal([]byte(pass), []byte(meshKey)) {
			conn.Write([]byte{socksVer5, 0x01})
			return
		}
		conn.Write([]byte{socksVer5, 0x00})
	}
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHdr); err != nil {
		return
	}
	if reqHdr[0] != socksVer5 || reqHdr[1] != cmdConnect {
		return
	}
	atyp := reqHdr[3]
	var addr string
	var port int
	switch atyp {
	case atypIPv4:
		b4 := make([]byte, 4)
		if n, err := io.ReadFull(conn, b4); err != nil || n < 4 {
			return
		}
		addr = net.IP(b4).String()
		var portRaw [2]byte
		if n, err := io.ReadFull(conn, portRaw[:]); err != nil || n < 2 {
			return
		}
		port = int(binary.BigEndian.Uint16(portRaw[:]))
	case atypDomain:
		b5 := make([]byte, 1)
		if n, err := io.ReadFull(conn, b5); err != nil || n < 1 {
			return
		}
		domLen := int(b5[0])
		dom := make([]byte, domLen)
		if n, err := io.ReadFull(conn, dom); err != nil || n < domLen {
			return
		}
		addr = string(dom)
		var portRaw [2]byte
		if n, err := io.ReadFull(conn, portRaw[:]); err != nil || n < 2 {
			return
		}
		port = int(binary.BigEndian.Uint16(portRaw[:]))
	case atypIPv6:
		b6 := make([]byte, 16)
		if n, err := io.ReadFull(conn, b6); err != nil || n < 16 {
			return
		}
		addr = net.IP(b6).String()
		var portRaw [2]byte
		if n, err := io.ReadFull(conn, portRaw[:]); err != nil || n < 2 {
			return
		}
		port = int(binary.BigEndian.Uint16(portRaw[:]))
	default:
		return
	}
	// Connect to target and relay.
	target := fmt.Sprintf("%s:%d", addr, port)
	remote, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		conn.Write([]byte{socksVer5, 0x05})
		return
	}
	defer remote.Close()
	conn.Write([]byte{socksVer5, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	// Relay
	go io.Copy(remote, conn)
	io.Copy(conn, remote)
}

func startSOCKS5Proxy(listenAddr string, requireAuth bool, meshKey string) {
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "labmesh: cannot listen on %s: %v\n", listenAddr, err)
		return
	}
	defer listener.Close()
	for {
		conn, err := listener.Accept()
		if err != nil {
			continue
		}
		go handleSOCKS5Conn(conn, requireAuth, meshKey)
	}
}

// ---------- LAN UDP discovery ----------

type beacon struct {
	Type    string `json:"type"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Updated int64  `json:"updated"`
	Sig     string `json:"sig,omitempty"`
}

func validHostPort(host string, port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	if net.ParseIP(host) == nil {
		// allow simple hostnames
		if len(host) == 0 || len(host) > 253 {
			return false
		}
		for _, r := range host {
			if !( (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.' ) {
				return false
			}
		}
	}
	return true
}

func beaconSig(key, host string, port int) string {
	if key == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(fmt.Sprintf("%s:%d", host, port)))
	return hex.EncodeToString(mac.Sum(nil))
}

func startLANDiscovery(stopCh chan struct{}, beacons *map[string]*beacon, beaconMu *sync.Mutex, port int, meshKey string) {
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		})
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "labmesh: cannot listen UDP %d: %v\n", port, err)
		close(stopCh)
		return
	}
	defer pc.Close()
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		buf := make([]byte, 512)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			continue
		}
		var b beacon
		if err := json.Unmarshal(buf[:n], &b); err != nil {
			continue
		}
		if b.Type != "gw" {
			continue
		}
		if !validHostPort(b.Host, b.Port) {
			continue
		}
		if meshKey != "" && b.Sig != beaconSig(meshKey, b.Host, b.Port) {
			continue
		}
		key := b.Host + ":" + strconv.Itoa(b.Port)
		beaconMu.Lock()
		if _, ok := (*beacons)[key]; !ok || b.Updated > (*beacons)[key].Updated {
			(*beacons)[key] = &b
		}
		beaconMu.Unlock()
	}
}

func broadcastBeacon(localIP string, port int, udpPort int, stopCh chan struct{}, meshKey string) {
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4bcast, Port: udpPort})
	if err != nil {
		fmt.Fprintf(os.Stderr, "labmesh: cannot setup broadcast\n")
		close(stopCh)
		return
	}
	defer conn.Close()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	// Send one beacon immediately so discovery is fast.
	{
		b := beacon{
			Type:    "gw",
			Host:    localIP,
			Port:    port,
			Updated: time.Now().Unix(),
			Sig:     beaconSig(meshKey, localIP, port),
		}
		data, _ := json.Marshal(b)
		conn.Write(data)
	}
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			b := beacon{
				Type:    "gw",
				Host:    localIP,
				Port:    port,
				Updated: time.Now().Unix(),
				Sig:     beaconSig(meshKey, localIP, port),
			}
			data, _ := json.Marshal(b)
			conn.Write(data)
		}
	}
}

func getLocalIP() string {
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
				if ip4 := ipnet.IP.To4(); ip4 != nil {
					return ip4.String()
				}
			}
		}
	}
	return "127.0.0.1"
}

// ---------- Cloud registry ----------

func cloudGetGateways(c Config) []beacon {
	if c.ServerURL == "" {
		return nil
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(c.ServerURL + "/mesh/gateways")
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	var result struct {
		Gateways []struct {
			Host    string `json:"host"`
			Port    int    `json:"port"`
			Updated int64  `json:"updated"`
		} `json:"gateways"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil
	}
	var beacons []beacon
	now := time.Now().Unix()
	for _, gw := range result.Gateways {
		if !validHostPort(gw.Host, gw.Port) {
			continue
		}
		if now-gw.Updated < 120 {
			beacons = append(beacons, beacon{
				Host: gw.Host,
				Port: gw.Port,
			})
		}
	}
	return beacons
}

func cloudRegisterGateway(c Config, host string) {
	if c.ServerURL == "" {
		return
	}
	client := &http.Client{Timeout: 10 * time.Second}
	payload := map[string]any{"key": c.Key, "host": host, "port": c.ProxyPort}
	data, _ := json.Marshal(payload)
	resp, err := client.Post(c.ServerURL+"/mesh/gateways", "application/json", strings.NewReader(string(data)))
	if err != nil {
		return
	}
	resp.Body.Close()
}

// ---------- env configuration ----------

func setProxyEnv(hostport string) {
	home, _ := os.UserHomeDir()
	userDir := filepath.Join(home, ".lab-mesh")
	ensureDir(userDir)
	envFile := filepath.Join(userDir, "env")
	content := fmt.Sprintf("export HTTP_PROXY=\"socks5://%s\"\nexport HTTPS_PROXY=\"socks5://%s\"\nexport ALL_PROXY=\"socks5://%s\"\n", hostport, hostport, hostport)
	os.WriteFile(envFile, []byte(content), 0644)
}

func clearProxyEnv() {
	home, _ := os.UserHomeDir()
	userDir := filepath.Join(home, ".lab-mesh")
	ensureDir(userDir)
	envFile := filepath.Join(userDir, "env")
	os.Remove(envFile)
}

// ---------- main orchestration ----------

type mode int

const (
	modeOffline mode = iota
	modeGateway
	modeClient
)

func runDaemon(c Config) {
	var m mode = modeOffline
	var beaconMap map[string]*beacon
	beaconMap = make(map[string]*beacon)
	var beaconMu sync.Mutex

	stopCh := make(chan struct{})
	go startLANDiscovery(stopCh, &beaconMap, &beaconMu, c.UDPPort, c.Key)

	proxyStarted := false
	broadcastStarted := false
	var broadcastStop chan struct{}
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		// Re-evaluate mode every interval.
		if hasInternet() {
			if m != modeGateway {
				m = modeGateway
				hostport := fmt.Sprintf("127.0.0.1:%d", c.ProxyPort)
				if !proxyStarted {
					proxyStarted = true
					go startSOCKS5Proxy(fmt.Sprintf(":%d", c.ProxyPort), c.Key != "", c.Key)
				}
				if !broadcastStarted {
					broadcastStarted = true
					broadcastStop = make(chan struct{})
					go broadcastBeacon(getLocalIP(), c.ProxyPort, c.UDPPort, broadcastStop, c.Key)
				}
				setProxyEnv(hostport)
				writeStatus(c, statusData{Mode: "gateway", Gateway: hostport, UpdatedAt: time.Now().Unix()})
				cloudRegisterGateway(c, getLocalIP())
			}
		} else {
			if m == modeGateway {
				m = modeOffline
				if broadcastStarted {
					close(broadcastStop)
					broadcastStarted = false
				}
				clearProxyEnv()
				writeStatus(c, statusData{Mode: "offline", LastError: "no internet"})
			}
			beacons := cloudGetGateways(c)
			beaconMu.Lock()
			for _, b := range beaconMap {
				if b.Host == getLocalIP() && b.Port == c.ProxyPort {
					continue
				}
				beacons = append(beacons, *b)
			}
			beaconMu.Unlock()
			if len(beacons) > 0 && m != modeClient {
				m = modeClient
				gw := beacons[0]
				hostport := fmt.Sprintf("%s:%d", gw.Host, gw.Port)
				setProxyEnv(hostport)
				writeStatus(c, statusData{Mode: "client", Gateway: hostport, UpdatedAt: time.Now().Unix()})
			}
		}
		time.Sleep(1 * time.Second)
	}
}

// splitCommand parses a single command string into argv, honoring single and double quotes.
func splitCommand(s string) []string {
	var parts []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if (ch == ' ' || ch == '\t') && !inSingle && !inDouble {
			if cur.Len() > 0 {
				parts = append(parts, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

// ---------- CLI ----------

func main() {
	c := LoadConfig()
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: lab-mesh <status|gateway|client|off|run|help>\n")
		os.Exit(1)
	}
	cmd := os.Args[1]

	switch cmd {
	case "status":
		s := readStatus(c)
		fmt.Printf("Mode: %s\n", s.Mode)
		if s.Gateway != "" {
			fmt.Printf("Gateway: %s\n", s.Gateway)
		}
		if s.Latency != "" {
			fmt.Printf("Latency: %s\n", s.Latency)
		}
		fmt.Printf("Updated: %s\n", time.Unix(s.UpdatedAt, 0).Format(time.RFC1123))

	case "gateway":
		ensureDir(c.statusFile)
		ensureDir(c.pidFile)
		_ = os.WriteFile(c.pidFile, []byte(strconv.Itoa(os.Getpid())), 0644)
		runDaemon(c)

	case "client":
		ensureDir(c.statusFile)
		_ = os.WriteFile(c.pidFile, []byte(strconv.Itoa(os.Getpid())), 0644)
		runDaemon(c)

	case "off":
		if data, err := os.ReadFile(c.pidFile); err == nil {
			pidStr := strings.TrimSpace(string(data))
			if _, err := strconv.Atoi(pidStr); err == nil {
				_ = exec.Command("kill", "-9", pidStr).Run()
			}
			os.Remove(c.pidFile)
		}
		clearProxyEnv()
		writeStatus(c, statusData{Mode: "offline"})
		fmt.Println("lab-mesh stopped.")

	case "run":
		if len(os.Args) < 3 {
			fmt.Fprintf(os.Stderr, "Usage: lab-mesh run <command>\n")
			os.Exit(1)
		}
		// Support both styles:
		//   lab-mesh run nmap -Pn -p 80 example.com   (already split by shell)
		//   lab-mesh run "nmap -Pn -p 80 example.com"  (single quoted string)
		var parts []string
		if len(os.Args) == 3 {
			parts = splitCommand(os.Args[2])
		} else {
			parts = append([]string{}, os.Args[2:]...)
		}
		if len(parts) == 0 {
			break
		}
		// Resolve a gateway hostport.
		hostport := ""
		beacons := cloudGetGateways(c)
		if len(beacons) > 0 {
			hostport = fmt.Sprintf("%s:%d", beacons[0].Host, beacons[0].Port)
		} else if hasInternet() {
			hostport = fmt.Sprintf("127.0.0.1:%d", c.ProxyPort)
		} else {
			// Read from env file written by daemon.
			home, _ := os.UserHomeDir()
			data, _ := os.ReadFile(filepath.Join(home, ".lab-mesh", "env"))
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "export ALL_PROXY=") {
					v := strings.TrimPrefix(line, "export ALL_PROXY=")
					v = strings.Trim(v, "\"")
					v = strings.TrimPrefix(v, "socks5://")
					hostport = v
				}
			}
		}
		if hostport != "" {
			setProxyEnv(hostport)
		}
		hp := hostport
		if hp == "" {
			hp = os.Getenv("ALL_PROXY")
			hp = strings.TrimPrefix(hp, "socks5://")
		}
		env := os.Environ()
		if hp != "" {
			env = append(env, "HTTP_PROXY=socks5://"+hp, "HTTPS_PROXY=socks5://"+hp, "ALL_PROXY=socks5://"+hp)
		}
		cmd := exec.Command(parts[0], parts[1:]...)
		cmd.Env = env
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		_ = cmd.Run()

	case "help":
		fmt.Fprint(os.Stderr, `lab-mesh v1.0

Commands:
  status    - show current mode, gateway, latency
  gateway   - force gateway mode (SOCKS5 proxy + LAN broadcast)
  client    - force client mode (use registry gateways)
  off       - stop the daemon
  run <cmd> - run a command with proxy env vars set
  help      - show this message
`)
	}
}