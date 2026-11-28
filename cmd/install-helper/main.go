// install-helper contains the operations that cannot safely be done with shell
// text substitutions: configuration migration and verified HTTPS readiness.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/private-radminlan/lanmesh/internal/config"
	"gopkg.in/yaml.v3"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("expected prepare, probe, ports or verify-elf")
	}
	switch args[0] {
	case "prepare":
		if len(args) != 3 && len(args) != 4 {
			return errors.New("prepare SOURCE_CONFIG DESTINATION_CONFIG [PUBLIC_HOST]")
		}
		publicHost := ""
		if len(args) == 4 {
			publicHost = strings.TrimSpace(args[3])
		}
		return prepare(args[1], args[2], publicHost)
	case "probe":
		if len(args) != 3 && len(args) != 4 {
			return errors.New("probe http|https SECONDS [ENDPOINT_HOST]")
		}
		seconds, err := strconv.Atoi(args[2])
		if err != nil || seconds < 1 || seconds > 120 {
			return errors.New("invalid timeout")
		}
		endpointHost := "127.0.0.1"
		if len(args) == 4 && strings.TrimSpace(args[3]) != "" {
			endpointHost = strings.TrimSpace(args[3])
		}
		return probe(args[1], time.Duration(seconds)*time.Second, endpointHost)
	case "ports":
		if len(args) != 2 {
			return errors.New("ports CONFIG")
		}
		cfg, err := config.LoadFile(args[1])
		if err != nil {
			return err
		}
		return checkPorts(cfg)
	case "verify-elf":
		if len(args) < 2 {
			return errors.New("verify-elf FILE...")
		}
		for _, path := range args[1:] {
			if err := verifyELF(path); err != nil {
				return err
			}
		}
		return nil
	case "set-bind-capability":
		if len(args) != 2 {
			return errors.New("set-bind-capability CADDY_BINARY")
		}
		return setBindCapability(args[1])
	}
	return errors.New("unknown operation")
}

func prepare(source, destination, publicHost string) error {
	var cfg config.Config
	var err error
	if _, err = os.Stat(source); errors.Is(err, os.ErrNotExist) {
		cfg, _, err = config.LoadOrCreate(destination)
		if err != nil {
			return err
		}
		if _, statErr := os.Stat(filepath.Join(filepath.Dir(source), "state.json")); statErr == nil {
			cfg.Storage.DataDir = "."
		}
	} else {
		if err != nil {
			return err
		}
		cfg, err = config.LoadFile(source)
		if err != nil {
			return err
		}
	}
	// Preserve credentials, network, storage, STUN and the optional TCP relay.
	// Only move the control listener behind the bundled HTTPS proxy.
	cfg.Server.Listen = "127.0.0.1:8080"
	cfg.Server.TLSCert, cfg.Server.TLSKey = "", ""
	if publicHost != "" {
		cfg.Server.AdminPublicURL = "https://" + net.JoinHostPort(publicHost, "8444")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	dataDir := cfg.Storage.DataDir
	if !filepath.IsAbs(dataDir) {
		dataDir = filepath.Join(filepath.Dir(source), dataDir)
	}
	dataDir, err = filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	if strings.ContainsAny(dataDir, "\r\n") {
		return errors.New("storage directory contains a newline")
	}
	// A dedicated service must not take ownership of an arbitrary shared path.
	base, err := filepath.Abs(filepath.Dir(source))
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(base, dataDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("custom storage outside the service data directory requires manual deployment; existing files were not changed")
	}
	contents, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.WriteFile(destination, contents, 0600); err != nil {
		return err
	}
	fmt.Println(dataDir)
	return nil
}

func checkPorts(cfg config.Config) error {
	var closers []interface{ Close() error }
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()
	for _, addr := range []string{":80", ":8443", ":8444", "127.0.0.1:2019", cfg.Server.Listen, cfg.Server.RelayListen} {
		if addr == "" {
			continue
		}
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("TCP %s unavailable: %w", addr, err)
		}
		closers = append(closers, l)
	}
	if addr := cfg.Server.STUNListen; addr != "" && !strings.EqualFold(strings.TrimSpace(addr), "off") {
		l, err := net.ListenPacket("udp", addr)
		if err != nil {
			return fmt.Errorf("UDP %s unavailable: %w", addr, err)
		}
		closers = append(closers, l)
	}
	return nil
}

func probe(scheme string, timeout time.Duration, endpointHost string) error {
	url := "http://127.0.0.1:8080/health"
	port := "8080"
	if scheme == "https" {
		if strings.TrimSpace(endpointHost) == "" {
			endpointHost = "127.0.0.1"
		}
		url, port = fmt.Sprintf("https://%s/health", net.JoinHostPort(endpointHost, "8443")), "8443"
	} else if scheme != "http" {
		return errors.New("expected http or https")
	}
	var tlsCfg *tls.Config
	if scheme == "https" {
		const caddyRootCAPath = "/var/lib/tlan-caddy/.local/share/caddy/pki/authorities/local/root.crt"
		if pemData, readErr := os.ReadFile(caddyRootCAPath); readErr == nil && len(pemData) > 0 {
			pool, poolErr := x509.SystemCertPool()
			if poolErr != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pemData) {
				tlsCfg = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
			}
		}
	}
	localAddrs := localInterfaceAddrs()
	primaryDial, fallbackDial := resolveProbeDialTargets(endpointHost, port, localAddrs)
	dialer := &net.Dialer{Timeout: 1500 * time.Millisecond}
	fallbackDialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		TLSClientConfig: tlsCfg,
		// Test the public endpoint first, falling back to loopback when an EIP
		// sits behind hairpinless cloud NAT; TLS verification still checks
		// endpointHost's certificate identity without skipping verification.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, primaryDial)
			if err == nil || fallbackDial == "" || fallbackDial == primaryDial {
				return conn, err
			}
			return fallbackDialer.DialContext(ctx, network, fallbackDial)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var last error
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		resp, err := client.Do(req)
		if err == nil {
			var body struct {
				Status string `json:"status"`
			}
			err = json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 4096)).Decode(&body)
			_ = resp.Body.Close()
			if err == nil && resp.StatusCode == 200 && body.Status == "ok" {
				return nil
			}
			err = fmt.Errorf("unexpected health response: HTTP %d", resp.StatusCode)
		}
		last = err
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s readiness failed: %w", scheme, last)
		case <-time.After(time.Second):
		}
	}
}

func localInterfaceAddrs() []netip.Addr {
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	addrs := make([]netip.Addr, 0, len(ifAddrs))
	for _, raw := range ifAddrs {
		var ip net.IP
		switch v := raw.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			addrs = append(addrs, addr.Unmap())
		}
	}
	return addrs
}

func resolveProbeDialTargets(endpointHost, port string, localAddrs []netip.Addr) (primary, fallback string) {
	loopback := net.JoinHostPort("127.0.0.1", port)
	host := strings.TrimSpace(strings.Trim(endpointHost, "[]"))
	if host == "" || strings.EqualFold(host, "localhost") {
		return loopback, ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() {
			return net.JoinHostPort(addr.String(), port), ""
		}
		target := net.JoinHostPort(addr.String(), port)
		for _, local := range localAddrs {
			if local.Unmap() == addr {
				return target, loopback
			}
		}
		// Non-local public IP (e.g. cloud NAT EIP): try EIP first, fall back to local Caddy if hairpin is disabled.
		return target, loopback
	}
	return net.JoinHostPort(host, port), loopback
}

func verifyELF(path string) error {
	f, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if f.Class != elf.ELFCLASS64 || f.Machine != elf.EM_X86_64 {
		return fmt.Errorf("%s is not Linux amd64", path)
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return fmt.Errorf("%s needs a dynamic loader; CentOS 7 glibc compatibility is not assured", path)
		}
	}
	return nil
}
