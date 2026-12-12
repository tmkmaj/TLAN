package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/elf"
	"encoding/binary"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/private-radminlan/lanmesh/internal/config"
)

func TestPreparePreservesExistingNetworkAndState(t *testing.T) {
	dir := t.TempDir()
	source, target := filepath.Join(dir, "config.yml"), filepath.Join(dir, "prepared.yml")
	before, _, err := config.LoadOrCreate(source)
	if err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(source)
	if err := prepare(source, target, ""); err != nil {
		t.Fatal(err)
	}
	after, err := config.LoadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("configuration unexpectedly changed: %+v", after.Server)
	}
	unchanged, _ := os.ReadFile(source)
	if !bytes.Equal(original, unchanged) {
		t.Fatal("source was modified")
	}
}

func TestPrepareMigratesOnlyControlTLS(t *testing.T) {
	dir := t.TempDir()
	source, target := filepath.Join(dir, "config.yml"), filepath.Join(dir, "prepared.yml")
	_, _, err := config.LoadOrCreate(source)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(source)
	b = bytes.Replace(b, []byte("listen: 127.0.0.1:8080"), []byte("listen: ':443'"), 1)
	b = bytes.Replace(b, []byte("tls_cert: \"\""), []byte("tls_cert: cert.pem"), 1)
	b = bytes.Replace(b, []byte("tls_key: \"\""), []byte("tls_key: key.pem"), 1)
	if err := os.WriteFile(source, b, 0600); err != nil {
		t.Fatal(err)
	}
	before, err := config.LoadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := prepare(source, target, ""); err != nil {
		t.Fatal(err)
	}
	after, err := config.LoadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	before.Server.Listen, before.Server.TLSCert, before.Server.TLSKey = "127.0.0.1:8080", "", ""
	if before != after {
		t.Fatal("migration changed unrelated settings")
	}
}

func TestPrepareLegacyStateAndInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	source, target := filepath.Join(dir, "config.yml"), filepath.Join(dir, "prepared.yml")
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepare(source, target, ""); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Storage.DataDir != "." {
		t.Fatal("legacy member state would be lost")
	}
	if _, err := os.Stat(source); !os.IsNotExist(err) {
		t.Fatal("preflight created source config")
	}
	if err := os.WriteFile(source, []byte("invalid: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepare(source, target, ""); err == nil {
		t.Fatal("accepted invalid config")
	}
}

func TestPrepareRejectsSharedStorage(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "config.yml")
	_, _, err := config.LoadOrCreate(source)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(source)
	b = bytes.Replace(b, []byte("data_dir: ./data"), []byte("data_dir: .."), 1)
	if err := os.WriteFile(source, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepare(source, filepath.Join(dir, "prepared.yml"), ""); err == nil {
		t.Fatal("accepted a shared parent directory")
	}
}

func TestVerifyELFRejectsDynamicLoaderAndWrongArchitecture(t *testing.T) {
	for _, test := range []struct {
		name           string
		machine        uint16
		dynamic, valid bool
	}{
		{"static", uint16(elf.EM_X86_64), false, true},
		{"dynamic", uint16(elf.EM_X86_64), true, false},
		{"arm", uint16(elf.EM_AARCH64), false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := make([]byte, 120)
			copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
			binary.LittleEndian.PutUint16(b[16:], 2)
			binary.LittleEndian.PutUint16(b[18:], test.machine)
			binary.LittleEndian.PutUint32(b[20:], 1)
			binary.LittleEndian.PutUint64(b[32:], 64)
			binary.LittleEndian.PutUint16(b[52:], 64)
			binary.LittleEndian.PutUint16(b[54:], 56)
			if test.dynamic {
				binary.LittleEndian.PutUint16(b[56:], 1)
				binary.LittleEndian.PutUint32(b[64:], uint32(elf.PT_INTERP))
			}
			path := filepath.Join(t.TempDir(), "binary")
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			err := verifyELF(path)
			if (err == nil) != test.valid {
				t.Fatalf("valid=%v err=%v", test.valid, err)
			}
		})
	}
}

func TestResolveProbeDialTargets(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("127.0.0.1")}

	p, f := resolveProbeDialTargets("", "8443", local)
	if p != "127.0.0.1:8443" || f != "" {
		t.Fatalf("empty host = (%q, %q)", p, f)
	}

	p, f = resolveProbeDialTargets("10.0.0.5", "8443", local)
	if p != "10.0.0.5:8443" || f != "127.0.0.1:8443" {
		t.Fatalf("local interface IP = (%q, %q)", p, f)
	}

	p, f = resolveProbeDialTargets("203.0.113.10", "8443", local)
	if p != "203.0.113.10:8443" || f != "127.0.0.1:8443" {
		t.Fatalf("NAT EIP = (%q, %q)", p, f)
	}

	p, f = resolveProbeDialTargets("tlan.example.com", "8443", local)
	if p != "tlan.example.com:8443" || f != "127.0.0.1:8443" {
		t.Fatalf("hostname = (%q, %q)", p, f)
	}
}

func TestClassifyAndCheckPublicHost(t *testing.T) {
	nonGlobal := []string{
		"",
		"127.0.0.1",
		"::1",
		"10.0.0.5",
		"172.17.0.6",
		"192.168.1.10",
		"100.64.0.1",
		"169.254.169.254",
		"fe80::1",
		"0.0.0.0",
		"::",
		"224.0.0.1",
		"240.0.0.1",
		"localhost",
		"api.localhost",
		"mybox.local",
		"fc00::1",
	}
	for _, host := range nonGlobal {
		if ok, reason := classifyPublicHost(host); ok {
			t.Errorf("classifyPublicHost(%q) = true, want false", host)
		} else if reason == "" {
			t.Errorf("classifyPublicHost(%q) returned empty reason", host)
		}
		if err := checkPublicHost(host); err == nil {
			t.Errorf("checkPublicHost(%q) = nil, want error", host)
		}
	}

	global := []string{
		"203.0.113.10",
		"8.8.8.8",
		"1.1.1.1",
		"2606:4700:4700::1111",
		"tlan.example.com",
	}
	for _, host := range global {
		if ok, reason := classifyPublicHost(host); !ok {
			t.Errorf("classifyPublicHost(%q) = false (%s), want true", host, reason)
		}
		if err := checkPublicHost(host); err != nil {
			t.Errorf("checkPublicHost(%q) = %v, want nil", host, err)
		}
	}
}

func TestProbeHTTPSRejectsNonGlobalHostByDefault(t *testing.T) {
	err := run([]string{"probe", "https", "2", "172.17.0.6"})
	if err == nil || !strings.Contains(err.Error(), "non-global") {
		t.Fatalf("probe https 172.17.0.6 err = %v, want non-global error", err)
	}
	err = run([]string{"probe", "https", "2", "127.0.0.1"})
	if err == nil || !strings.Contains(err.Error(), "non-global") {
		t.Fatalf("probe https 127.0.0.1 err = %v, want non-global error", err)
	}
	err = run([]string{"check-host", "10.0.0.8"})
	if err == nil || !strings.Contains(err.Error(), "non-global") {
		t.Fatalf("check-host 10.0.0.8 err = %v, want non-global error", err)
	}
	if err := run([]string{"check-host", "203.0.113.10"}); err != nil {
		t.Fatalf("check-host 203.0.113.10 err = %v, want nil", err)
	}
}

func newTestSelfSignedCert(t *testing.T, dnsNames []string, ips []net.IP, cn string) (tls.Certificate, *x509.CertPool, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool, leaf
}

func TestProbeOnceVerifiesTLSCertificateSAN(t *testing.T) {
	healthHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	// 1) Cert issued only for private IP 172.17.0.6 fails when probed as public EIP 203.0.113.10.
	privCert, privPool, _ := newTestSelfSignedCert(t, nil, []net.IP{net.ParseIP("172.17.0.6")}, "172.17.0.6")
	srvPriv := httptest.NewUnstartedServer(healthHandler)
	srvPriv.TLS = &tls.Config{Certificates: []tls.Certificate{privCert}}
	srvPriv.StartTLS()
	defer srvPriv.Close()

	makeClient := func(pool *x509.CertPool, serverName string, targetAddr string) *http.Client {
		return &http.Client{
			Timeout: 2 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    pool,
					ServerName: serverName,
					MinVersion: tls.VersionTLS12,
				},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, targetAddr)
				},
			},
		}
	}

	srvPrivAddr := srvPriv.Listener.Addr().String()
	// Probing private-IP cert as EIP 203.0.113.10 must fail (exact NAT DNAT mismatch bug).
	if err := probeOnce(context.Background(), makeClient(privPool, "203.0.113.10", srvPrivAddr), "https", "https://203.0.113.10:8443/health", "203.0.113.10"); err == nil {
		t.Fatal("expected TLS verification failure when cert SAN is 172.17.0.6 but PUBLIC_HOST is 203.0.113.10")
	}
	// Probing private-IP cert with matching host 172.17.0.6 passes SAN check.
	if err := probeOnce(context.Background(), makeClient(privPool, "172.17.0.6", srvPrivAddr), "https", "https://172.17.0.6:8443/health", "172.17.0.6"); err != nil {
		t.Fatalf("matching IP SAN probe failed: %v", err)
	}

	// 2) Cert issued for public EIP 203.0.113.10 passes when dialed via local hairpin fallback.
	eipCert, eipPool, _ := newTestSelfSignedCert(t, nil, []net.IP{net.ParseIP("203.0.113.10")}, "203.0.113.10")
	srvEIP := httptest.NewUnstartedServer(healthHandler)
	srvEIP.TLS = &tls.Config{Certificates: []tls.Certificate{eipCert}}
	srvEIP.StartTLS()
	defer srvEIP.Close()
	if err := probeOnce(context.Background(), makeClient(eipPool, "203.0.113.10", srvEIP.Listener.Addr().String()), "https", "https://203.0.113.10:8443/health", "203.0.113.10"); err != nil {
		t.Fatalf("matching EIP SAN probe failed: %v", err)
	}

	// 3) Cert issued for DNS name passes matching host and rejects mismatched host.
	dnsCert, dnsPool, dnsLeaf := newTestSelfSignedCert(t, []string{"tlan.example.com"}, nil, "tlan.example.com")
	srvDNS := httptest.NewUnstartedServer(healthHandler)
	srvDNS.TLS = &tls.Config{Certificates: []tls.Certificate{dnsCert}}
	srvDNS.StartTLS()
	defer srvDNS.Close()
	if err := probeOnce(context.Background(), makeClient(dnsPool, "tlan.example.com", srvDNS.Listener.Addr().String()), "https", "https://tlan.example.com:8443/health", "tlan.example.com"); err != nil {
		t.Fatalf("matching DNS SAN probe failed: %v", err)
	}
	if err := verifyTLSResponseCert(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{dnsLeaf}}, "other.example.com"); err == nil {
		t.Fatal("verifyTLSResponseCert accepted mismatched DNS SAN")
	}

	// 4) Direct verifyTLSResponseCert edge cases: nil state and CN-only cert without SAN.
	if err := verifyTLSResponseCert(nil, "203.0.113.10"); err == nil {
		t.Fatal("verifyTLSResponseCert accepted nil TLS state")
	}
	_, _, cnOnlyLeaf := newTestSelfSignedCert(t, nil, nil, "tlan.example.com")
	if err := verifyTLSResponseCert(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cnOnlyLeaf}}, "tlan.example.com"); err == nil {
		t.Fatal("verifyTLSResponseCert accepted CN-only cert without DNS SAN")
	}
}
