package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Jipok/wgctrl-go"
	"github.com/Jipok/wgctrl-go/wgtypes"
)

type WireguardConfig struct {
	PrivateKey string
	Address    []string
	ListenPort int
	MTU        int
	Peers      []PeerConfig

	// AmneziaWG Specific Configuration
	Jc, Jmin, Jmax     int
	S1, S2, S3, S4     int
	H1, H2, H3, H4     string
	I1, I2, I3, I4, I5 string

	// 3.0+
	HeaderProtectionKey  string
	ContentPadding       wgtypes.UintRange
	RekeyAfterTime       wgtypes.UintRange
	RekeyTimeout         wgtypes.UintRange
	RejectAfterTime      wgtypes.UintRange
	KeepaliveTimeout     wgtypes.UintRange
	MaxHandshakeAttempts wgtypes.UintRange
	RandomTrailers       *bool
	DisableCookies       *bool

	deviceConfig wgtypes.Config
}

type PeerConfig struct {
	PublicKey           string
	AllowedIPs          string
	Endpoint            string
	PresharedKey        string
	PersistentKeepalive int
}

func findExistingDnsrInterfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var res []string
	for _, iface := range ifaces {
		if strings.HasPrefix(iface.Name, "dnsr") {
			if _, err := strconv.Atoi(strings.TrimPrefix(iface.Name, "dnsr")); err == nil {
				res = append(res, iface.Name)
			}
		}
	}
	return res
}

func setupTunnels() {
	var valid []*Tunnel
	for _, t := range tunnels {
		if t.ConfigPath != "" {
			config, err := parseWGConfig(t.ConfigPath)
			if err == nil {
				err = validateConfig(config)
			}
			if err != nil {
				log.Printf(red("[%s] Invalid configuration (%s): %v"), t.Name, t.ConfigPath, err)
				continue
			}
			t.config = config
		}
		valid = append(valid, t)
	}
	if len(valid) == 0 {
		log.Fatal(red("No valid tunnel configurations"))
	}
	tunnels = valid
	if useNFT {
		execCommand("nft add table ip dnsr-nat")
		execCommand("nft add chain ip dnsr-nat postrouting { type nat hook postrouting priority 100 \\; }")
		execCommand("nft add chain ip dnsr-nat mangle_forward { type filter hook forward priority mangle \\; }")
	}
	retryTunnels(context.Background())
}

func retryTunnels(ctx context.Context) bool {
	initialized := false
	for i, t := range tunnels {
		if ctx.Err() != nil {
			return initialized
		}
		if t.Link != nil || time.Now().Before(t.retryAt) {
			continue
		}
		if err := setupTunnel(ctx, t, i); err != nil {
			if t.retryDelay == 0 {
				t.retryDelay = 3 * time.Second
			} else if t.retryDelay*2 < time.Minute {
				t.retryDelay *= 2
			}
			t.retryAt = time.Now().Add(t.retryDelay)
			log.Printf(yellow("[%s] Initialization failed (%s): %v; retry in %s"), t.Name, tunnelLabel(t), err, t.retryDelay)
		} else {
			t.retryDelay = 0
			t.retryAt = time.Time{}
			initialized = true
		}
	}
	return initialized
}

func setupTunnel(ctx context.Context, t *Tunnel, index int) error {
	if t.config != nil {
		resolveCtx, cancel := context.WithTimeout(ctx, args.CheckTimeout)
		defer cancel()
		for i, peer := range t.config.Peers {
			if peer.Endpoint == "" {
				continue
			}
			host, _, _ := net.SplitHostPort(peer.Endpoint) // validated before initialization
			addrs, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
			if err != nil {
				return fmt.Errorf("failed to resolve endpoint for peer %d: %w", i+1, err)
			}
			if len(addrs) == 0 {
				return fmt.Errorf("no addresses found for peer %d endpoint %s", i+1, host)
			}
			addr := addrs[0]
			for _, candidate := range addrs {
				if ip4 := candidate.IP.To4(); ip4 != nil {
					addr = net.IPAddr{IP: ip4}
					break
				}
			}
			endpoint := t.config.deviceConfig.Peers[i].Endpoint
			endpoint.IP, endpoint.Zone = addr.IP, addr.Zone
			registerEndpointIP(addr.IP)
		}
		if err := resolveCtx.Err(); err != nil {
			return err
		}
		// Do not remove an interface created by another service while DNS was pending.
		if _, err := net.InterfaceByName(t.Name); err == nil {
			return fmt.Errorf("interface %s already exists", t.Name)
		}
		if err := setupInterface(t, t.config); err != nil {
			killAWG(t)
			removeInterface(t.Name, true)
			t.AddressIP = ""
			return err
		}
	}

	iface, err := net.InterfaceByName(t.Name)
	if err != nil {
		return err
	}
	if iface.Flags&net.FlagUp == 0 {
		return fmt.Errorf("interface `%s` is down", t.Name)
	}

	// Keep probe setup idempotent across unclean exits with an external interface.
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/"+t.Name+"/rp_filter", []byte("2"), 0644)
	t.probeMetric = 1000 + index
	for _, host := range probeHosts {
		execCommand("ip", "route", "replace", host+"/32", "dev", t.Name, "scope", "global", "table", "default", "metric", strconv.Itoa(t.probeMetric))
	}
	setUpMasquerade(t)
	t.Link = iface
	log.Printf(green("Interface `%s` (%s) successfully configured"), t.Name, tunnelLabel(t))
	return nil
}

func killAWG(t *Tunnel) {
	if t.AWGProcess != nil {
		_ = syscall.Kill(-t.AWGProcess.Pid, syscall.SIGTERM)
		t.AWGProcess = nil
	}
}

// removeInterface drops iptables NAT/MSS rules for the interface (nft table is dropped as a whole)
// and deletes the interface itself if it was created by dnsr
func removeInterface(name string, deleteLink bool) {
	if !useNFT {
		execCommand(fmt.Sprintf("iptables -t nat -D POSTROUTING -o %s -j MASQUERADE", name))
		execCommand(fmt.Sprintf("iptables -t mangle -D FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1340", name))
	}
	if _, err := net.InterfaceByName(name); err == nil && deleteLink {
		execCommand("ip", "link", "delete", name)
		log.Printf(green("Interface `%s` successfully removed"), name)
	}
}

func cleanupExistingInterfaces(names []string) {
	if useNFT {
		execCommand("nft delete table ip dnsr-nat")
	}
	for _, name := range names {
		removeInterface(name, true)
	}
	removeNfqueue()
}

func removeTunnels() {
	for _, t := range tunnels {
		killAWG(t)
	}

	if args.Persistent {
		for _, t := range tunnels {
			if t.Link != nil {
				fmt.Printf(yellow("WireGuard interface '%s' remains active.\n"), t.Name)
			}
		}
		return
	}
	if useNFT {
		execCommand("nft delete table ip dnsr-nat")
	}
	for _, t := range tunnels {
		if t.Link == nil {
			continue
		}
		if t.ConfigPath == "" {
			for _, host := range probeHosts {
				execCommand("ip", "route", "del", host+"/32", "dev", t.Name, "table", "default", "metric", strconv.Itoa(t.probeMetric))
			}
		}
		removeInterface(t.Name, t.ConfigPath != "")
	}
}

func parseWGConfig(filename string) (*WireguardConfig, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to open config file: %v", err)
	}
	defer file.Close()

	config := &WireguardConfig{}
	var currentPeer *PeerConfig

	scanner := bufio.NewScanner(file)
	var section string

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments
		if idx := strings.Index(line, "#"); idx != -1 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Determine section
		if line == "[Interface]" {
			section = "interface"
			continue
		} else if line == "[Peer]" {
			section = "peer"
			currentPeer = &PeerConfig{}
			config.Peers = append(config.Peers, *currentPeer)
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			log.Printf(yellow("Warning:")+" Skipped invalid line (no '='): %s", line)
			continue
		}
		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])

		if args.Verbose {
			if key == "PrivateKey" || key == "PresharedKey" || key == "HeaderProtectionKey" {
				log.Printf("Processing: %s = <redacted>", key)
			} else {
				log.Printf("Processing: %s = %s", key, value)
			}
		}

		switch section {
		case "interface":
			switch key {
			// Standard WireGuard Params
			case "PrivateKey":
				config.PrivateKey = value
			case "Address":
				for _, addr := range strings.Split(value, ",") {
					if addr = strings.TrimSpace(addr); addr != "" {
						config.Address = append(config.Address, addr)
					}
				}
			case "MTU":
				mtu, err := strconv.Atoi(value)
				if err == nil {
					config.MTU = mtu
				}
			case "ListenPort":
				port, err := strconv.Atoi(value)
				if err != nil {
					return nil, fmt.Errorf("invalid ListenPort: %v", err)
				}
				config.ListenPort = port
			case "DNS", "PostUp", "PostDown", "PreUp", "PreDown", "Table", "FwMark":
				if args.Verbose {
					log.Printf("Info: Ignoring supported but unused key: %s", key)
				}

			// AmneziaWG Integer Params
			case "Jc":
				if v, err := strconv.Atoi(value); err == nil {
					config.Jc = v
				}
			case "Jmin":
				if v, err := strconv.Atoi(value); err == nil {
					config.Jmin = v
				}
			case "Jmax":
				if v, err := strconv.Atoi(value); err == nil {
					config.Jmax = v
				}
			case "S1":
				if v, err := strconv.Atoi(value); err == nil {
					config.S1 = v
				}
			case "S2":
				if v, err := strconv.Atoi(value); err == nil {
					config.S2 = v
				}
			case "S3":
				if v, err := strconv.Atoi(value); err == nil {
					config.S3 = v
				}
			case "S4":
				if v, err := strconv.Atoi(value); err == nil {
					config.S4 = v
				}

			// AmneziaWG String Params
			case "H1":
				config.H1 = value
			case "H2":
				config.H2 = value
			case "H3":
				config.H3 = value
			case "H4":
				config.H4 = value

			// AmneziaWG Init Packet Magic Params
			case "I1":
				config.I1 = value
			case "I2":
				config.I2 = value
			case "I3":
				config.I3 = value
			case "I4":
				config.I4 = value
			case "I5":
				config.I5 = value

			// AmneziaWG 3.0+ params
			case "HeaderProtectionKey":
				config.HeaderProtectionKey = value
			case "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts":
				r, err := wgtypes.ParseUintRange(value)
				if err != nil {
					return nil, fmt.Errorf("invalid %s: %v", key, err)
				}
				switch key {
				case "ContentPaddingAddition":
					config.ContentPadding = r
				case "RekeyAfterTime":
					config.RekeyAfterTime = r
				case "RekeyTimeout":
					config.RekeyTimeout = r
				case "RejectAfterTime":
					config.RejectAfterTime = r
				case "KeepaliveTimeout":
					config.KeepaliveTimeout = r
				case "MaxHandshakeAttempts":
					config.MaxHandshakeAttempts = r
				}
			case "RandomTrailers":
				v := parseOnOff(value)
				config.RandomTrailers = &v
			case "DisableCookies":
				v := parseOnOff(value)
				config.DisableCookies = &v

			default:
				log.Printf(yellow("Warning:")+" Unknown or unsupported config key in [Interface]: %s", key)
			}
		case "peer":
			if len(config.Peers) > 0 {
				currentPeer = &config.Peers[len(config.Peers)-1]
				switch key {
				case "PublicKey":
					currentPeer.PublicKey = value
				case "AllowedIPs":
					currentPeer.AllowedIPs = value
				case "Endpoint":
					currentPeer.Endpoint = value
				case "PresharedKey":
					currentPeer.PresharedKey = value
				case "PersistentKeepalive":
					ka, err := strconv.Atoi(value)
					if err == nil {
						currentPeer.PersistentKeepalive = ka
					}
				default:
					log.Printf(yellow("Warning:")+"Unknown or unsupported config key in [Peer]: %s", key)
				}
			}
		default:
			log.Printf(yellow("Warning:")+" Key defined outside of [Interface] or [Peer] section: %s", key)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading config: %v", err)
	}

	return config, nil
}

func parseOnOff(s string) bool {
	switch strings.ToLower(s) {
	case "on", "true", "yes", "1":
		return true
	}
	return false
}

func setupInterface(t *Tunnel, config *WireguardConfig) error {
	ifName := t.Name

	// Check if config requires AmneziaWG interface
	isAmnezia := config.Jc > 0 || config.H1 != "" || config.I1 != "" ||
		config.HeaderProtectionKey != "" || !config.ContentPadding.IsZero() ||
		!config.RekeyAfterTime.IsZero() || !config.RekeyTimeout.IsZero() ||
		!config.RejectAfterTime.IsZero() || !config.KeepaliveTimeout.IsZero() ||
		!config.MaxHandshakeAttempts.IsZero() || config.RandomTrailers != nil || config.DisableCookies != nil

	interfaceType := "wireguard"
	if isAmnezia {
		interfaceType = "amneziawg"
	}

	if args.Verbose {
		log.Printf("Creating interface: %s (%s)", ifName, interfaceType)
	}

	// Load appropriate kernel module
	execCommand("modprobe", interfaceType)

	// Attempt to create the interface via kernel (iproute2)
	cmdStr := fmt.Sprintf("ip link add dev %s type %s", ifName, interfaceType)
	cmd := exec.Command("sh", "-c", cmdStr)
	output, err := cmd.CombinedOutput()

	if err != nil {
		if isAmnezia {
			if args.Verbose {
				log.Printf("Kernel module '%s' not found or unsupported. Trying userspace fallback...", interfaceType)
			}

			// Seek amneziawg-go in $PATH or try in local folder
			awgBinPath, err := exec.LookPath("amneziawg-go")
			if err != nil {
				awgBinPath = "./amneziawg-go"
				if !fileExists(awgBinPath) && !fileExists("amneziawg-go") {
					fmt.Print(red("AmneziaWG kernel module is missing, and the userspace 'amneziawg-go' alternative was not found in PATH or locally.") + "\n" +
						"There are various solutions:" + "\n" +
						"1) Download the userspace implementation (Doesn't require kernel modules/DKMS):" + "\n" +
						green("    wget https://raw.githubusercontent.com/Jipok/jwg/refs/heads/master/amneziawg-go -O amneziawg-go") + "\n" +
						green("    chmod +x amneziawg-go") + "\n" +
						"2) OR install the kernel module" + "\n")
					return fmt.Errorf("amneziawg kernel module and amneziawg-go binary are both missing")
				}
			}

			if args.Verbose {
				log.Printf("Using userspace implementation at: %s", awgBinPath)
			}

			// Execute userspace implementation in foreground mode
			awgCmd := exec.Command(awgBinPath, "-f", ifName)

			// Ensure the daemon is killed if our main process crashes (Pdeathsig) and put it in its own process group (Setpgid) for clean group kills
			awgCmd.SysProcAttr = &syscall.SysProcAttr{
				Pdeathsig: syscall.SIGTERM,
				Setpgid:   true,
			}

			// Thread-safe output capturing
			var awgMu sync.Mutex
			var awgBuf bytes.Buffer
			pr, pw := io.Pipe()
			awgCmd.Stdout = pw
			awgCmd.Stderr = pw
			go func() {
				defer pr.Close()
				buf := make([]byte, 4096)
				for {
					n, err := pr.Read(buf)
					if n > 0 {
						awgMu.Lock()
						awgBuf.Write(buf[:n])
						awgMu.Unlock()
					}
					if err != nil {
						return
					}
				}
			}()

			if err := awgCmd.Start(); err != nil {
				pw.Close()
				return fmt.Errorf("failed to start amneziawg-go: %w", err)
			}
			t.AWGProcess = awgCmd.Process

			// Wait for the process in a background goroutine to prevent zombies
			procDead := make(chan struct{})
			go func() {
				awgCmd.Wait()
				pw.Close()
				close(procDead)
			}()

			// Wait up to 5 seconds for the interface to appear
			interfaceCreated := false
			for i := 0; i < 50; i++ {
				if _, err := net.InterfaceByName(ifName); err == nil {
					interfaceCreated = true
					break
				}

				select {
				case <-procDead:
					// Process exited before creating the interface
					i = 50
				case <-time.After(100 * time.Millisecond):
					// Continue polling
				}
			}

			if !interfaceCreated {
				fmt.Println(red(fmt.Sprintf("\nError: Interface `%s` was not created by amneziawg-go.", ifName)))

				// If the process is somehow still hanging, kill it
				select {
				case <-procDead:
					// Already dead, good
				case <-time.After(100 * time.Millisecond):
					// Still alive after failure, forcefully terminate its process group
					syscall.Kill(-t.AWGProcess.Pid, syscall.SIGTERM)
				}
				t.AWGProcess = nil

				awgMu.Lock()
				outputStr := strings.TrimSpace(awgBuf.String())
				awgMu.Unlock()
				if outputStr != "" {
					fmt.Printf(yellow("Daemon output:\n%s\n"), outputStr)
				} else {
					fmt.Println(yellow("Notice: No error output captured. This often happens on NixOS due to missing dynamic linkers for downloaded binaries."))
				}

				fmt.Println("\nTo diagnose, try running it manually:")
				fmt.Println(green("  sudo " + awgBinPath + " -f " + ifName))
				return fmt.Errorf("interface `%s` was not created by amneziawg-go", ifName)
			}

			if args.Verbose {
				log.Printf("Userspace interface `%s` initialized successfully.", ifName)
			}
		} else {
			// Regular WireGuard failure handling
			fmt.Printf(red("Failed to create WireGuard interface: %v\n"), err)
			if args.Verbose {
				fmt.Printf("Output: %s\n", string(output))
			}
			fmt.Print("Your kernel doesn't support direct WireGuard interface creation.\n" +
				"There are various solutions:\n" +
				"1) Install the wireguard kernel tools:\n" +
				green("    sudo apt install wireguard") + "\n" +
				"2) For routers (OpenWrt):\n" +
				green("    opkg install wireguard-tools") + "\n")
			return fmt.Errorf("failed to create WireGuard interface %s: %w", ifName, err)
		}
	}

	// Set MTU if specified
	if config.MTU > 0 {
		execCommand("ip", "link", "set", "dev", ifName, "mtu", strconv.Itoa(config.MTU))
	}

	// Set IP address(es)
	if args.Verbose {
		log.Printf("Setting IP address on %s: %s", ifName, config.Address)
	}
	for _, addr := range config.Address {
		execCommand("ip", "addr", "add", addr, "dev", ifName)
		ip, _, _ := strings.Cut(addr, "/")
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil && t.AddressIP == "" {
			t.AddressIP = ip
		}
	}

	// Create WireGuard client
	wgClient, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("failed to create WireGuard client: %v", err)
	}
	defer wgClient.Close()

	if err := wgClient.ConfigureDevice(ifName, config.deviceConfig); err != nil {
		return fmt.Errorf("failed to configure WireGuard device: %v", err)
	}

	// Bring up interface
	if args.Verbose {
		log.Printf("Bringing up interface %s", ifName)
	}
	execCommand("ip", "link", "set", "up", "dev", ifName)

	// Display final configuration
	if args.Verbose {
		log.Printf("=========================")
		device, err := wgClient.Device(ifName)
		if err != nil {
			log.Printf(yellow("Warning:")+" failed to show configuration: %v", err)
		} else {
			log.Printf("Interface: %s", device.Name)
			log.Printf("  Public key: %s", device.PublicKey.String())
			log.Printf("  Listen port: %d", device.ListenPort)
			for _, peer := range device.Peers {
				log.Printf("  Peer: %s", peer.PublicKey.String())
				log.Printf("    Endpoint: %s", peer.Endpoint)
				log.Printf("    Allowed IPs: %v", peer.AllowedIPs)
			}
		}
		log.Printf("=========================")
	}
	return nil
}

// Validate and prepare all static fields before attempting network-dependent initialization.
func validateConfig(config *WireguardConfig) error {
	if config.PrivateKey == "" {
		return fmt.Errorf("private key is required")
	}
	if len(config.Address) == 0 {
		return fmt.Errorf("address is required")
	}
	for _, addr := range config.Address {
		if _, _, err := net.ParseCIDR(addr); err != nil && net.ParseIP(addr) == nil {
			return fmt.Errorf("invalid Address: %v", err)
		}
	}
	if config.ListenPort < 0 || config.ListenPort > 65535 {
		return fmt.Errorf("ListenPort must be between 0 and 65535")
	}

	// Parse private key
	privateKey, err := wgtypes.ParseKey(config.PrivateKey)
	if err != nil {
		return fmt.Errorf("failed to parse private key: %v", err)
	}

	// Configure WireGuard device
	peerConfigs := make([]wgtypes.PeerConfig, len(config.Peers))
	for i, peer := range config.Peers {
		if args.Verbose {
			log.Printf("Configuring peer %d with public key: %s", i+1, peer.PublicKey)
		}

		pubKey, err := wgtypes.ParseKey(peer.PublicKey)
		if err != nil {
			return fmt.Errorf("failed to parse public key for peer %d: %v", i+1, err)
		}

		peerConfig := wgtypes.PeerConfig{
			PublicKey: pubKey,
		}

		if peer.AllowedIPs == "" {
			return fmt.Errorf("allowed IPs are required for peer %d", i+1)
		}
		allowedIPs := strings.Split(peer.AllowedIPs, ",")
		for _, ipStr := range allowedIPs {
			_, ipNet, err := net.ParseCIDR(strings.TrimSpace(ipStr))
			if err != nil {
				return fmt.Errorf("failed to parse AllowedIPs for peer %d: %v", i+1, err)
			}
			peerConfig.AllowedIPs = append(peerConfig.AllowedIPs, *ipNet)
		}

		if peer.Endpoint != "" {
			host, port, err := net.SplitHostPort(peer.Endpoint)
			if err != nil {
				return fmt.Errorf("invalid endpoint for peer %d: %v", i+1, err)
			}
			if host == "" {
				return fmt.Errorf("endpoint host is required for peer %d", i+1)
			}
			n, err := net.LookupPort("udp", port)
			if err != nil || n <= 0 {
				return fmt.Errorf("invalid endpoint port for peer %d: %q", i+1, port)
			}
			peerConfig.Endpoint = &net.UDPAddr{Port: n}
		}

		if peer.PresharedKey != "" {
			psk, err := wgtypes.ParseKey(peer.PresharedKey)
			if err != nil {
				return fmt.Errorf("failed to parse preshared key for peer %d: %v", i+1, err)
			}
			peerConfig.PresharedKey = &psk
		}

		if peer.PersistentKeepalive > 0 {
			ka := time.Duration(peer.PersistentKeepalive) * time.Second
			peerConfig.PersistentKeepaliveInterval = &ka
		}

		peerConfigs[i] = peerConfig
	}

	// Apply WireGuard configuration
	deviceConfig := wgtypes.Config{
		PrivateKey: &privateKey,
		ListenPort: &config.ListenPort,
		Peers:      peerConfigs,
	}

	// Junk Packet parameters
	if config.Jc > 0 {
		deviceConfig.Jc = &config.Jc
	}
	if config.Jmin > 0 {
		deviceConfig.Jmin = &config.Jmin
	}
	if config.Jmax > 0 {
		deviceConfig.Jmax = &config.Jmax
	}

	// Message Padding parameters
	if config.S1 > 0 {
		deviceConfig.S1 = &config.S1
	}
	if config.S2 > 0 {
		deviceConfig.S2 = &config.S2
	}
	if config.S3 > 0 {
		deviceConfig.S3 = &config.S3
	}
	if config.S4 > 0 {
		deviceConfig.S4 = &config.S4
	}

	// Message Magic Headers
	if config.H1 != "" {
		deviceConfig.H1 = &config.H1
	}
	if config.H2 != "" {
		deviceConfig.H2 = &config.H2
	}
	if config.H3 != "" {
		deviceConfig.H3 = &config.H3
	}
	if config.H4 != "" {
		deviceConfig.H4 = &config.H4
	}

	// Init Packet params
	if config.I1 != "" {
		deviceConfig.I1 = &config.I1
	}
	if config.I2 != "" {
		deviceConfig.I2 = &config.I2
	}
	if config.I3 != "" {
		deviceConfig.I3 = &config.I3
	}
	if config.I4 != "" {
		deviceConfig.I4 = &config.I4
	}
	if config.I5 != "" {
		deviceConfig.I5 = &config.I5
	}

	// AmneziaWG 3.0+ params
	if config.HeaderProtectionKey != "" {
		key, err := base64.StdEncoding.DecodeString(config.HeaderProtectionKey)
		if err != nil {
			return fmt.Errorf("invalid HeaderProtectionKey: %v", err)
		}
		if len(key) != 32 {
			return fmt.Errorf("invalid HeaderProtectionKey: expected 32 bytes, got %d", len(key))
		}
		deviceConfig.HeaderProtectionKey = (*[32]byte)(key)
	}
	if !config.ContentPadding.IsZero() {
		deviceConfig.ContentPaddingAddition = &config.ContentPadding
	}
	if !config.RekeyAfterTime.IsZero() {
		deviceConfig.RekeyAfterTime = &config.RekeyAfterTime
	}
	if !config.RekeyTimeout.IsZero() {
		deviceConfig.RekeyTimeout = &config.RekeyTimeout
	}
	if !config.RejectAfterTime.IsZero() {
		deviceConfig.RejectAfterTime = &config.RejectAfterTime
	}
	if !config.KeepaliveTimeout.IsZero() {
		deviceConfig.KeepaliveTimeout = &config.KeepaliveTimeout
	}
	if !config.MaxHandshakeAttempts.IsZero() {
		deviceConfig.MaxHandshakeAttempts = &config.MaxHandshakeAttempts
	}
	deviceConfig.RandomTrailers = config.RandomTrailers
	deviceConfig.DisableCookies = config.DisableCookies

	config.deviceConfig = deviceConfig
	return nil
}

///////////////////////////////////////////////////////////////////////////////

func setUpMasquerade(t *Tunnel) {
	if useNFT {
		execCommand("nft add rule ip dnsr-nat postrouting oifname", t.Name, "masquerade")
		execCommand("nft add rule ip dnsr-nat mangle_forward oifname", t.Name, "tcp flags syn tcp option maxseg size set 1340")
	} else {
		execCommand(fmt.Sprintf("iptables -t nat -A POSTROUTING -o %s -j MASQUERADE", t.Name))
		execCommand(fmt.Sprintf("iptables -t mangle -I FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1340", t.Name))
	}
}
