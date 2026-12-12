package filetransfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/internal/plugins"
	"github.com/private-radminlan/lanmesh/pkg/pluginsdk"
)

func TestEngineLifecycleWithPluginManager(t *testing.T) {
	storeRoot := t.TempDir()
	mgr, err := plugins.NewManager(plugins.ManagerOptions{RootDir: storeRoot})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	eng, err := NewEngine(EngineOptions{
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	mgr.RegisterBuiltin(eng)
	if err := mgr.UpdateContext(context.Background(), pluginsdk.ContextUpdateParams{
		Connected:      true,
		NetworkID:      "net-1",
		LocalDeviceID:  "dev-b",
		LocalVirtualIP: "127.0.0.1",
	}); err != nil {
		t.Fatalf("UpdateContext: %v", err)
	}

	// Starts uninstalled -> NOT listening.
	if eng.IsEnabled() || eng.ListenAddr() != "" {
		t.Fatalf("engine must not listen while uninstalled: enabled=%v addr=%q", eng.IsEnabled(), eng.ListenAddr())
	}

	// Voluntary install starts listener.
	if _, err := mgr.Install(context.Background(), core.BuiltinFileTransferManifest(), nil, nil); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if !eng.IsEnabled() || eng.ListenAddr() == "" {
		t.Fatalf("engine must listen after install: enabled=%v addr=%q", eng.IsEnabled(), eng.ListenAddr())
	}

	// Disable immediately closes listener.
	if err := mgr.SetEnabled(context.Background(), core.PluginIDFileTransfer, false); err != nil {
		t.Fatalf("SetEnabled(false): %v", err)
	}
	if eng.IsEnabled() || eng.ListenAddr() != "" {
		t.Fatalf("engine must stop listening on disable: enabled=%v addr=%q", eng.IsEnabled(), eng.ListenAddr())
	}

	// Re-enable then Uninstall closes listener again.
	if err := mgr.SetEnabled(context.Background(), core.PluginIDFileTransfer, true); err != nil {
		t.Fatalf("SetEnabled(true): %v", err)
	}
	if eng.ListenAddr() == "" {
		t.Fatal("expected listener active after re-enable")
	}
	if err := mgr.Uninstall(context.Background(), core.PluginIDFileTransfer); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if eng.IsEnabled() || eng.ListenAddr() != "" {
		t.Fatalf("engine must stop listening on uninstall: enabled=%v addr=%q", eng.IsEnabled(), eng.ListenAddr())
	}
}

func TestEndToEndTransferConsentAutoAcceptAndDedupe(t *testing.T) {
	saveDir := filepath.Join(t.TempDir(), "recv-files")
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := SaveConfig(cfgPath, Config{SaveDir: saveDir, AutoAcceptEnabled: false}); err != nil {
		t.Fatal(err)
	}

	var promptCount atomic.Int32
	receiver, err := NewEngine(EngineOptions{
		ConfigPath: cfgPath,
		ListenAddr: "127.0.0.1:0",
		OnIncomingOffer: func(_ context.Context, offer IncomingOffer) (Decision, error) {
			promptCount.Add(1)
			if offer.SenderDeviceID != "dev-a" || len(offer.Files) != 2 {
				t.Errorf("unexpected incoming offer: %+v", offer)
			}
			// Accept and trust sender so the second transfer auto-accepts!
			return DecisionAcceptAndTrust, nil
		},
	})
	if err != nil {
		t.Fatalf("NewEngine receiver: %v", err)
	}
	defer receiver.Close()

	peerA := clientapi.Device{
		ID:               "dev-a",
		Name:             "Alice",
		VirtualIP:        "127.0.0.1",
		Online:           true,
		InstalledPlugins: []string{core.PluginIDFileTransfer},
	}
	if err := receiver.Enable(context.Background(), "", pluginsdk.ContextUpdateParams{
		Connected:      true,
		NetworkID:      "net-1",
		LocalDeviceID:  "dev-b",
		LocalName:      "Bob",
		LocalVirtualIP: "127.0.0.1",
		Peers:          []pluginsdk.PeerInfo{{ID: "dev-a", Name: "Alice", VirtualIP: "127.0.0.1", Online: true, InstalledPlugins: []string{core.PluginIDFileTransfer}}},
	}); err != nil {
		t.Fatalf("receiver.Enable: %v", err)
	}

	recvAddr := receiver.ListenAddr()
	if recvAddr == "" {
		t.Fatal("receiver failed to bind listen address")
	}

	var senderProgressSeen atomic.Int32
	sender, err := NewEngine(EngineOptions{
		ListenAddr: "127.0.0.1:0",
		PeerAddrResolver: func(peer clientapi.Device) string {
			if peer.ID == "dev-b" {
				return recvAddr
			}
			return "127.0.0.1:1"
		},
		OnProgress: func(_ TransferSnapshot) {
			senderProgressSeen.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewEngine sender: %v", err)
	}
	defer sender.Close()

	peerB := clientapi.Device{
		ID:               "dev-b",
		Name:             "Bob",
		VirtualIP:        "127.0.0.1",
		Online:           true,
		InstalledPlugins: []string{core.PluginIDFileTransfer},
	}
	if err := sender.Enable(context.Background(), "", pluginsdk.ContextUpdateParams{
		Connected:      true,
		NetworkID:      "net-1",
		LocalDeviceID:  "dev-a",
		LocalName:      "Alice",
		LocalVirtualIP: "127.0.0.1",
		Peers:          []pluginsdk.PeerInfo{{ID: "dev-b", Name: "Bob", VirtualIP: "127.0.0.1", Online: true, InstalledPlugins: []string{core.PluginIDFileTransfer}}},
	}); err != nil {
		t.Fatalf("sender.Enable: %v", err)
	}
	_ = peerA

	// Create one multi-chunk file (~600 KiB) and one empty file (0 bytes).
	srcDir := t.TempDir()
	bigData := make([]byte, 600*1024+137)
	if _, err := rand.Read(bigData); err != nil {
		t.Fatal(err)
	}
	bigPath := filepath.Join(srcDir, "payload.bin")
	emptyPath := filepath.Join(srcDir, "empty.txt")
	if err := os.WriteFile(bigPath, bigData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(emptyPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	// First send: prompts user -> DecisionAcceptAndTrust.
	results, err := sender.SendFiles(context.Background(), []clientapi.Device{peerB}, []string{bigPath, emptyPath})
	if err != nil {
		t.Fatalf("SendFiles #1: %v", err)
	}
	if len(results) != 1 || results[0].Error != nil || results[0].State != StateCompleted {
		t.Fatalf("SendFiles #1 result = %+v", results)
	}
	if promptCount.Load() != 1 {
		t.Fatalf("promptCount = %d, want 1", promptCount.Load())
	}
	if senderProgressSeen.Load() == 0 {
		t.Fatal("expected progress callbacks on sender")
	}

	gotBig, err := os.ReadFile(filepath.Join(saveDir, "payload.bin"))
	if err != nil || !bytes.Equal(gotBig, bigData) {
		t.Fatalf("saved payload.bin mismatch: err=%v len=%d", err, len(gotBig))
	}
	gotEmpty, err := os.ReadFile(filepath.Join(saveDir, "empty.txt"))
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("saved empty.txt mismatch: err=%v len=%d", err, len(gotEmpty))
	}

	// Verify config persisted AutoAcceptEnabled=true and dev-a in whitelist.
	reloadedCfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reloadedCfg.ShouldAutoAccept("dev-a") {
		t.Fatalf("expected dev-a auto-accepted after DecisionAcceptAndTrust: %+v", reloadedCfg)
	}

	// Second send: auto-accepted without prompting, and auto-deduped to "payload (1).bin"!
	results2, err := sender.SendFiles(context.Background(), []clientapi.Device{peerB}, []string{bigPath})
	if err != nil {
		t.Fatalf("SendFiles #2: %v", err)
	}
	if len(results2) != 1 || results2[0].Error != nil || results2[0].State != StateCompleted {
		t.Fatalf("SendFiles #2 result = %+v", results2)
	}
	if promptCount.Load() != 1 {
		t.Fatalf("second send should auto-accept without prompting; promptCount = %d", promptCount.Load())
	}
	gotDedup, err := os.ReadFile(filepath.Join(saveDir, "payload (1).bin"))
	if err != nil || !bytes.Equal(gotDedup, bigData) {
		t.Fatalf("deduped payload (1).bin mismatch: err=%v len=%d", err, len(gotDedup))
	}

	// Ensure zero leftover .part files exist in saveDir.
	entries, err := os.ReadDir(saveDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".part") {
			t.Fatalf("leftover partial file found: %s", entry.Name())
		}
	}
}

func TestMultiRecipientEnforcesOnlineAndMutualPluginWithoutBlockingValidPeers(t *testing.T) {
	saveDir := filepath.Join(t.TempDir(), "recv")
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	_ = SaveConfig(cfgPath, Config{
		SaveDir:             saveDir,
		AutoAcceptEnabled:   true,
		AutoAcceptDeviceIDs: []string{"dev-sender"},
	})

	receiver, err := NewEngine(EngineOptions{
		ConfigPath: cfgPath,
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()

	_ = receiver.Enable(context.Background(), "", pluginsdk.ContextUpdateParams{
		Connected:      true,
		NetworkID:      "net-1",
		LocalDeviceID:  "dev-ok",
		LocalVirtualIP: "127.0.0.1",
		Peers:          []pluginsdk.PeerInfo{{ID: "dev-sender", Name: "Sender", VirtualIP: "127.0.0.1", Online: true, InstalledPlugins: []string{core.PluginIDFileTransfer}}},
	})

	sender, err := NewEngine(EngineOptions{
		ListenAddr: "127.0.0.1:0",
		PeerAddrResolver: func(peer clientapi.Device) string {
			if peer.ID == "dev-ok" {
				return receiver.ListenAddr()
			}
			return "127.0.0.1:1"
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	_ = sender.Enable(context.Background(), "", pluginsdk.ContextUpdateParams{
		Connected:      true,
		NetworkID:      "net-1",
		LocalDeviceID:  "dev-sender",
		LocalVirtualIP: "127.0.0.1",
	})

	srcFile := filepath.Join(t.TempDir(), "note.txt")
	if err := os.WriteFile(srcFile, []byte("hello multi-recipient"), 0o644); err != nil {
		t.Fatal(err)
	}

	recipients := []clientapi.Device{
		{ID: "dev-no-plugin", Name: "NoPlugin", VirtualIP: "10.240.0.4", Online: true, InstalledPlugins: nil},
		{ID: "dev-offline", Name: "Offline", VirtualIP: "10.240.0.5", Online: false, InstalledPlugins: []string{core.PluginIDFileTransfer}},
		{ID: "dev-ok", Name: "ReadyPeer", VirtualIP: "127.0.0.1", Online: true, InstalledPlugins: []string{core.PluginIDFileTransfer}},
	}

	results, err := sender.SendFiles(context.Background(), recipients, []string{srcFile})
	if err != nil {
		t.Fatalf("SendFiles: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("len(results) = %d, want 3", len(results))
	}
	if !errors.Is(results[0].Error, plugins.ErrPeerPluginNotInstalled) {
		t.Fatalf("results[0] (missing plugin) err = %v, want ErrPeerPluginNotInstalled", results[0].Error)
	}
	if !errors.Is(results[1].Error, ErrPeerOffline) {
		t.Fatalf("results[1] (offline) err = %v, want ErrPeerOffline", results[1].Error)
	}
	if results[2].Error != nil || results[2].State != StateCompleted {
		t.Fatalf("results[2] (valid peer) = %+v, want completed", results[2])
	}
	got, err := os.ReadFile(filepath.Join(saveDir, "note.txt"))
	if err != nil || string(got) != "hello multi-recipient" {
		t.Fatalf("valid peer did not receive file cleanly: err=%v got=%q", err, got)
	}
}

func TestSecuritySpoofedSenderAndCorruptSHA256AndDisabledRejection(t *testing.T) {
	saveDir := filepath.Join(t.TempDir(), "recv")
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	_ = SaveConfig(cfgPath, Config{
		SaveDir:             saveDir,
		AutoAcceptEnabled:   true,
		AutoAcceptDeviceIDs: []string{"dev-trusted", "dev-real"},
	})

	var offerCallbackCalled atomic.Bool
	receiver, err := NewEngine(EngineOptions{
		ConfigPath: cfgPath,
		ListenAddr: "127.0.0.1:0",
		OnIncomingOffer: func(_ context.Context, _ IncomingOffer) (Decision, error) {
			offerCallbackCalled.Store(true)
			return DecisionAccept, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()

	_ = receiver.Enable(context.Background(), "", pluginsdk.ContextUpdateParams{
		Connected:      true,
		NetworkID:      "net-1",
		LocalDeviceID:  "dev-b",
		LocalVirtualIP: "127.0.0.1",
		Peers: []pluginsdk.PeerInfo{
			// dev-trusted has IP 10.240.0.99 (NOT 127.0.0.1), so 127.0.0.1 claiming to be dev-trusted is spoofed!
			{ID: "dev-trusted", Name: "Trusted", VirtualIP: "10.240.0.99", Online: true},
			// dev-real matches 127.0.0.1.
			{ID: "dev-real", Name: "Real", VirtualIP: "127.0.0.1", Online: true},
		},
	})

	// 1. Spoofed sender DeviceID (remoteIP 127.0.0.1 != 10.240.0.99) -> ReasonUnauthorized.
	{
		conn, err := net.DialTimeout("tcp", receiver.ListenAddr(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = writePreamble(conn)
		_ = writeJSONFrame(conn, MsgOffer, OfferMessage{
			TransferID:       "spoof-1",
			NetworkID:        "net-1",
			SenderDeviceID:   "dev-trusted",
			ReceiverDeviceID: "dev-b",
			PluginID:         core.PluginIDFileTransfer,
			Files:            []FileMeta{{ID: "f1", Name: "evil.txt", Size: 4, SHA256: strings.Repeat("a", 64)}},
		})
		mType, payload, err := readFrame(conn, MaxControlFrameSize)
		_ = conn.Close()
		if err != nil || mType != MsgDecision {
			t.Fatalf("expected decision on spoof, got type=%x err=%v", mType, err)
		}
		var dec DecisionMessage
		_ = json.Unmarshal(payload, &dec)
		if dec.Accepted || dec.ReasonCode != ReasonUnauthorized {
			t.Fatalf("spoof decision = %+v, want unauthorized", dec)
		}
		if offerCallbackCalled.Load() {
			t.Fatal("spoofed sender must never reach OnIncomingOffer")
		}
	}

	// 2. Corrupt SHA-256 checksum -> receiver rejects ACK and cleans up .part file.
	{
		data := []byte("corrupted-file-bytes")
		wrongHash := strings.Repeat("b", 64)
		conn, err := net.DialTimeout("tcp", receiver.ListenAddr(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = writePreamble(conn)
		_ = writeJSONFrame(conn, MsgOffer, OfferMessage{
			TransferID:       "corrupt-1",
			NetworkID:        "net-1",
			SenderDeviceID:   "dev-real",
			ReceiverDeviceID: "dev-b",
			PluginID:         core.PluginIDFileTransfer,
			Files:            []FileMeta{{ID: "f1", Name: "bad.bin", Size: int64(len(data)), SHA256: wrongHash}},
		})
		mType, payload, err := readFrame(conn, MaxControlFrameSize)
		if err != nil || mType != MsgDecision {
			t.Fatalf("read decision: type=%x err=%v", mType, err)
		}
		var dec DecisionMessage
		_ = json.Unmarshal(payload, &dec)
		if !dec.Accepted {
			t.Fatalf("expected auto-accept for dev-real, got %+v", dec)
		}
		_ = writeJSONFrame(conn, MsgFileStart, FileStartMessage{
			TransferID: "corrupt-1", FileID: "f1", Name: "bad.bin", Size: int64(len(data)), SHA256: wrongHash,
		})
		_ = writeChunkFrame(conn, 0, data)
		_ = writeJSONFrame(conn, MsgFileEnd, FileEndMessage{
			TransferID: "corrupt-1", FileID: "f1", SHA256: wrongHash,
		})
		ackType, ackPayload, err := readFrame(conn, MaxControlFrameSize)
		_ = conn.Close()
		if err != nil || ackType != MsgFileAck {
			t.Fatalf("expected FILE_ACK, got type=%x err=%v", ackType, err)
		}
		var ack FileAckMessage
		_ = json.Unmarshal(ackPayload, &ack)
		if ack.OK || ack.SHA256Verified {
			t.Fatalf("expected failed checksum ACK, got %+v", ack)
		}
		if entries, _ := os.ReadDir(saveDir); len(entries) != 0 {
			t.Fatalf("expected saveDir completely clean after corrupt transfer, got %d files", len(entries))
		}
	}

	// 3. Disabled plugin replies with reason_code: "plugin_not_installed".
	{
		_ = receiver.Disable(context.Background())
		c1, c2 := net.Pipe()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer c2.Close()
			receiver.handleIncomingConn(c2)
		}()
		sum := sha256.Sum256([]byte("x"))
		_ = writePreamble(c1)
		_ = writeJSONFrame(c1, MsgOffer, OfferMessage{
			TransferID:       "disabled-1",
			NetworkID:        "net-1",
			SenderDeviceID:   "dev-real",
			ReceiverDeviceID: "dev-b",
			PluginID:         core.PluginIDFileTransfer,
			Files:            []FileMeta{{ID: "f1", Name: "a.txt", Size: 1, SHA256: hex.EncodeToString(sum[:])}},
		})
		mType, payload, err := readFrame(c1, MaxControlFrameSize)
		_ = c1.Close()
		wg.Wait()
		if err != nil || mType != MsgDecision {
			t.Fatalf("expected decision on disabled plugin, got type=%x err=%v", mType, err)
		}
		var dec DecisionMessage
		_ = json.Unmarshal(payload, &dec)
		if dec.Accepted || dec.ReasonCode != ReasonPluginNotInstalled {
			t.Fatalf("disabled decision = %+v, want plugin_not_installed", dec)
		}
	}
}

func TestTransferRejectAndCancel(t *testing.T) {
	// Test Reject
	receiver, err := NewEngine(EngineOptions{
		ConfigPath: filepath.Join(t.TempDir(), "cfg.json"),
		ListenAddr: "127.0.0.1:0",
		OnIncomingOffer: func(_ context.Context, _ IncomingOffer) (Decision, error) {
			return DecisionReject, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	_ = receiver.Enable(context.Background(), "", pluginsdk.ContextUpdateParams{
		Connected:      true,
		NetworkID:      "net-1",
		LocalDeviceID:  "dev-b",
		LocalVirtualIP: "127.0.0.1",
		Peers:          []pluginsdk.PeerInfo{{ID: "dev-a", Name: "Alice", VirtualIP: "127.0.0.1", Online: true}},
	})

	sender, err := NewEngine(EngineOptions{
		ListenAddr: "127.0.0.1:0",
		PeerAddrResolver: func(_ clientapi.Device) string {
			return receiver.ListenAddr()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	_ = sender.Enable(context.Background(), "", pluginsdk.ContextUpdateParams{
		Connected:      true,
		NetworkID:      "net-1",
		LocalDeviceID:  "dev-a",
		LocalVirtualIP: "127.0.0.1",
	})

	srcFile := filepath.Join(t.TempDir(), "reject.txt")
	_ = os.WriteFile(srcFile, []byte("no thanks"), 0o644)

	res, err := sender.SendFiles(context.Background(), []clientapi.Device{{
		ID: "dev-b", Name: "Bob", VirtualIP: "127.0.0.1", Online: true, InstalledPlugins: []string{core.PluginIDFileTransfer},
	}}, []string{srcFile})
	if err != nil {
		t.Fatalf("SendFiles reject: %v", err)
	}
	if len(res) != 1 || !errors.Is(res[0].Error, ErrTransferRejected) || res[0].State != StateRejected {
		t.Fatalf("expected ErrTransferRejected, got %+v", res)
	}

	// Test Cancel during consent wait
	inConsent := make(chan struct{})
	receiver.SetCallbacks(func(ctx context.Context, _ IncomingOffer) (Decision, error) {
		close(inConsent)
		<-ctx.Done()
		return DecisionReject, ctx.Err()
	}, nil, nil)

	sendDone := make(chan []SendResult, 1)
	go func() {
		r, _ := sender.SendFiles(context.Background(), []clientapi.Device{{
			ID: "dev-b", Name: "Bob", VirtualIP: "127.0.0.1", Online: true, InstalledPlugins: []string{core.PluginIDFileTransfer},
		}}, []string{srcFile})
		sendDone <- r
	}()

	<-inConsent
	// Find active sender transfer and cancel it.
	var activeID string
	for _, tr := range sender.Transfers() {
		if !tr.IsTerminal() {
			activeID = tr.TransferID
			break
		}
	}
	if activeID == "" || !sender.Cancel(activeID) {
		t.Fatalf("failed to cancel active transfer (id=%q)", activeID)
	}

	cancelRes := <-sendDone
	if len(cancelRes) != 1 || !errors.Is(cancelRes[0].Error, ErrTransferCanceled) || cancelRes[0].State != StateCanceled {
		t.Fatalf("expected ErrTransferCanceled, got %+v", cancelRes)
	}
}
