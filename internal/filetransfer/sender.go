package filetransfer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/internal/plugins"
)

type preparedFile struct {
	Path string
	Meta FileMeta
}

// SendFiles sends one or more local files to one or more online channel peers.
//
// Pre-flight rules enforced per recipient (so a failing/missing peer never blocks
// valid recipients):
//   - Local file-transfer plugin must be enabled (else plugins.ErrLocalPluginNotInstalled).
//   - Target peer must be online (else ErrPeerOffline).
//   - Target peer must advertise "file-transfer" in InstalledPlugins
//     (else plugins.ErrPeerPluginNotInstalled).
//
// File SHA-256 digests are computed once before fanning out concurrently
// (bounded by MaxConcurrentSends, default 4).
func (e *Engine) SendFiles(ctx context.Context, recipients []clientapi.Device, filePaths []string) ([]SendResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(recipients) == 0 {
		return nil, ErrNoRecipients
	}
	if len(filePaths) == 0 {
		return nil, ErrNoFiles
	}
	if len(filePaths) > MaxFilesPerOffer {
		return nil, fmt.Errorf("too many files selected (max %d)", MaxFilesPerOffer)
	}

	e.mu.RLock()
	enabled := e.enabled
	peerCtx := e.peerCtx.Clone()
	maxConc := e.opts.MaxConcurrentSends
	e.mu.RUnlock()

	if !enabled {
		return nil, plugins.ErrLocalPluginNotInstalled
	}
	if !peerCtx.Connected {
		return nil, ErrNotConnected
	}

	prepared, totalBytes, fileNames, err := prepareFiles(filePaths)
	if err != nil {
		return nil, err
	}

	// Deduplicate recipients while preserving caller order.
	uniqueRecipients := make([]clientapi.Device, 0, len(recipients))
	seen := make(map[string]struct{}, len(recipients))
	for _, r := range recipients {
		if r.ID == "" {
			continue
		}
		if _, dup := seen[r.ID]; dup {
			continue
		}
		seen[r.ID] = struct{}{}
		uniqueRecipients = append(uniqueRecipients, r)
	}
	if len(uniqueRecipients) == 0 {
		return nil, ErrNoRecipients
	}

	results := make([]SendResult, len(uniqueRecipients))
	type job struct {
		index int
		peer  clientapi.Device
	}
	var toSend []job

	for i, peer := range uniqueRecipients {
		if !peer.Online {
			results[i] = SendResult{
				Peer:  peer,
				State: StateFailed,
				Error: ErrPeerOffline,
			}
			continue
		}
		if err := plugins.CheckMutualInstalled(core.PluginIDFileTransfer, peer, true); err != nil {
			results[i] = SendResult{
				Peer:  peer,
				State: StateFailed,
				Error: err,
			}
			continue
		}
		toSend = append(toSend, job{index: i, peer: peer})
	}

	if len(toSend) == 0 {
		return results, nil
	}

	sem := make(chan struct{}, maxConc)
	var wg sync.WaitGroup
	for _, j := range toSend {
		wg.Add(1)
		go func(item job) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[item.index] = e.sendToSinglePeer(ctx, peerCtx, item.peer, prepared, fileNames, totalBytes)
		}(j)
	}
	wg.Wait()
	return results, nil
}

func (e *Engine) sendToSinglePeer(
	parentCtx context.Context,
	peerCtx PeerContext,
	peer clientapi.Device,
	files []preparedFile,
	fileNames []string,
	totalBytes int64,
) SendResult {
	e.mu.RLock()
	ioTimeout := e.opts.IOTimeout
	consentTimeout := e.opts.ConsentTimeout
	dialTimeout := e.opts.DialTimeout
	e.mu.RUnlock()

	transferID := "ft-" + randomHex(8)
	transferCtx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	peerName := strings.TrimSpace(peer.Name)
	if peerName == "" {
		peerName = peer.ID
	}

	e.registerTransfer(TransferSnapshot{
		TransferID: transferID,
		Direction:  DirectionSend,
		PeerID:     peer.ID,
		PeerName:   peerName,
		PeerIP:     peer.VirtualIP,
		FileNames:  append([]string(nil), fileNames...),
		TotalBytes: totalBytes,
		State:      StateWaitingConsent,
	}, cancel)

	fail := func(state, reasonCode string, err error) SendResult {
		if snap, ok := e.updateTransfer(transferID, func(s *TransferSnapshot) {
			s.State = state
			s.ReasonCode = reasonCode
			if err != nil {
				s.Error = err.Error()
			}
		}); ok {
			e.emitDone(snap)
		}
		return SendResult{
			TransferID: transferID,
			Peer:       peer,
			State:      state,
			Error:      err,
		}
	}

	targetAddr := e.peerAddress(peer)
	dialer := &net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.DialContext(transferCtx, "tcp", targetAddr)
	if err != nil {
		if transferCtx.Err() != nil {
			return fail(StateCanceled, "", ErrTransferCanceled)
		}
		return fail(StateFailed, "", fmt.Errorf("connect to %s (%s): %w", peerName, targetAddr, err))
	}
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetWriteBuffer(2 << 20)
		_ = tc.SetReadBuffer(2 << 20)
	}

	stopWatch := context.AfterFunc(transferCtx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopWatch()

	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	if err := writePreamble(conn); err != nil {
		return fail(StateFailed, "", err)
	}

	metas := make([]FileMeta, len(files))
	for i, f := range files {
		metas[i] = f.Meta
	}
	offer := OfferMessage{
		TransferID:       transferID,
		NetworkID:        peerCtx.NetworkID,
		SenderDeviceID:   peerCtx.LocalDeviceID,
		SenderName:       peerCtx.LocalName,
		ReceiverDeviceID: peer.ID,
		PluginID:         core.PluginIDFileTransfer,
		Files:            metas,
	}
	if err := writeJSONFrame(conn, MsgOffer, offer); err != nil {
		return fail(StateFailed, "", fmt.Errorf("send offer: %w", err))
	}

	// Wait for receiver's DECISION (consent / auto-accept / rejection).
	_ = conn.SetDeadline(time.Now().Add(consentTimeout + 5*time.Second))
	msgType, payload, err := readFrame(conn, MaxControlFrameSize)
	if err != nil {
		if transferCtx.Err() != nil {
			return fail(StateCanceled, "", ErrTransferCanceled)
		}
		return fail(StateFailed, "", fmt.Errorf("read decision: %w", err))
	}
	if msgType == MsgCancel {
		return fail(StateCanceled, "", ErrTransferCanceled)
	}
	if msgType != MsgDecision {
		return fail(StateFailed, "", fmt.Errorf("expected DECISION (0x02), got 0x%02x", msgType))
	}
	var decision DecisionMessage
	if err := json.Unmarshal(payload, &decision); err != nil {
		return fail(StateFailed, "", fmt.Errorf("decode decision: %w", err))
	}
	if !decision.Accepted {
		switch decision.ReasonCode {
		case ReasonPluginNotInstalled:
			return fail(StateFailed, ReasonPluginNotInstalled, plugins.ErrPeerPluginNotInstalled)
		case ReasonRejected:
			return fail(StateRejected, ReasonRejected, ErrTransferRejected)
		default:
			msg := decision.Message
			if msg == "" {
				msg = decision.ReasonCode
			}
			if msg == "" {
				msg = "rejected by peer"
			}
			return fail(StateFailed, decision.ReasonCode, errors.New(msg))
		}
	}

	if snap, ok := e.updateTransfer(transferID, func(s *TransferSnapshot) {
		s.State = StateTransferring
		s.AutoAccepted = decision.AutoAccepted
	}); ok {
		e.emitProgress(snap)
	}

	startTime := time.Now()
	var totalSent int64
	lastEmit := time.Time{}
	buf := make([]byte, ChunkSize)

	for idx, pf := range files {
		if transferCtx.Err() != nil {
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_ = writeJSONFrame(conn, MsgCancel, CancelMessage{TransferID: transferID, Reason: "canceled by sender"})
			return fail(StateCanceled, "", ErrTransferCanceled)
		}

		f, openErr := os.Open(pf.Path)
		if openErr != nil {
			return fail(StateFailed, "", fmt.Errorf("open %q: %w", pf.Meta.Name, openErr))
		}

		_ = conn.SetDeadline(time.Now().Add(ioTimeout))
		if err := writeJSONFrame(conn, MsgFileStart, FileStartMessage{
			TransferID: transferID,
			FileID:     pf.Meta.ID,
			Name:       pf.Meta.Name,
			Size:       pf.Meta.Size,
			SHA256:     pf.Meta.SHA256,
		}); err != nil {
			_ = f.Close()
			return fail(StateFailed, "", fmt.Errorf("send FILE_START for %q: %w", pf.Meta.Name, err))
		}

		var sentForFile int64
		for {
			if transferCtx.Err() != nil {
				_ = f.Close()
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_ = writeJSONFrame(conn, MsgCancel, CancelMessage{TransferID: transferID, Reason: "canceled by sender"})
				return fail(StateCanceled, "", ErrTransferCanceled)
			}
			n, rErr := f.Read(buf)
			if n > 0 {
				if sentForFile+int64(n) > pf.Meta.Size {
					_ = f.Close()
					return fail(StateFailed, "", fmt.Errorf("file %q grew during transfer", pf.Meta.Name))
				}
				_ = conn.SetDeadline(time.Now().Add(ioTimeout))
				if wErr := writeChunkFrame(conn, uint32(idx), buf[:n]); wErr != nil {
					_ = f.Close()
					if transferCtx.Err() != nil {
						return fail(StateCanceled, "", ErrTransferCanceled)
					}
					return fail(StateFailed, "", fmt.Errorf("send chunk for %q: %w", pf.Meta.Name, wErr))
				}
				sentForFile += int64(n)
				totalSent += int64(n)
				now := time.Now()
				if now.Sub(lastEmit) >= 100*time.Millisecond || totalSent == totalBytes {
					lastEmit = now
					elapsed := now.Sub(startTime).Seconds()
					var speed int64
					if elapsed > 0 {
						speed = int64(float64(totalSent) / elapsed)
					}
					if snap, ok := e.updateTransfer(transferID, func(s *TransferSnapshot) {
						s.DoneBytes = totalSent
						s.SpeedBPS = speed
					}); ok {
						e.emitProgress(snap)
					}
				}
			}
			if errors.Is(rErr, io.EOF) {
				break
			}
			if rErr != nil {
				_ = f.Close()
				return fail(StateFailed, "", fmt.Errorf("read %q: %w", pf.Meta.Name, rErr))
			}
		}
		_ = f.Close()

		if sentForFile != pf.Meta.Size {
			return fail(StateFailed, "", fmt.Errorf("file %q changed size during transfer", pf.Meta.Name))
		}

		_ = conn.SetDeadline(time.Now().Add(ioTimeout))
		if err := writeJSONFrame(conn, MsgFileEnd, FileEndMessage{
			TransferID: transferID,
			FileID:     pf.Meta.ID,
			SHA256:     pf.Meta.SHA256,
		}); err != nil {
			return fail(StateFailed, "", fmt.Errorf("send FILE_END for %q: %w", pf.Meta.Name, err))
		}

		ackType, ackPayload, err := readFrame(conn, MaxControlFrameSize)
		if err != nil {
			if transferCtx.Err() != nil {
				return fail(StateCanceled, "", ErrTransferCanceled)
			}
			return fail(StateFailed, "", fmt.Errorf("read FILE_ACK for %q: %w", pf.Meta.Name, err))
		}
		if ackType == MsgCancel {
			return fail(StateCanceled, "", ErrTransferCanceled)
		}
		if ackType != MsgFileAck {
			return fail(StateFailed, "", fmt.Errorf("expected FILE_ACK (0x06), got 0x%02x", ackType))
		}
		var ack FileAckMessage
		if err := json.Unmarshal(ackPayload, &ack); err != nil {
			return fail(StateFailed, "", fmt.Errorf("decode FILE_ACK: %w", err))
		}
		if !ack.OK || !ack.SHA256Verified {
			errText := ack.Error
			if errText == "" {
				errText = "peer rejected file integrity"
			}
			return fail(StateFailed, "", fmt.Errorf("peer failed to save %q: %s", pf.Meta.Name, errText))
		}
	}

	elapsed := time.Since(startTime).Seconds()
	var finalSpeed int64
	if elapsed > 0 {
		finalSpeed = int64(float64(totalSent) / elapsed)
	}
	if snap, ok := e.updateTransfer(transferID, func(s *TransferSnapshot) {
		s.State = StateCompleted
		s.DoneBytes = totalSent
		s.SpeedBPS = finalSpeed
	}); ok {
		e.emitDone(snap)
	}
	return SendResult{
		TransferID: transferID,
		Peer:       peer,
		State:      StateCompleted,
	}
}

func prepareFiles(filePaths []string) ([]preparedFile, int64, []string, error) {
	prepared := make([]preparedFile, 0, len(filePaths))
	names := make([]string, 0, len(filePaths))
	var totalBytes int64
	buf := make([]byte, ChunkSize)

	for i, rawPath := range filePaths {
		absPath, err := filepath.Abs(rawPath)
		if err != nil {
			return nil, 0, nil, fmt.Errorf("resolve file %q: %w", rawPath, err)
		}
		info, err := os.Stat(absPath)
		if err != nil {
			return nil, 0, nil, fmt.Errorf("stat %q: %w", rawPath, err)
		}
		if info.IsDir() {
			return nil, 0, nil, fmt.Errorf("%q is a directory; only files can be transferred", rawPath)
		}
		safeName, err := SanitizeFilename(filepath.Base(absPath))
		if err != nil {
			return nil, 0, nil, fmt.Errorf("invalid filename %q: %w", rawPath, err)
		}

		f, err := os.Open(absPath)
		if err != nil {
			return nil, 0, nil, fmt.Errorf("open %q: %w", rawPath, err)
		}
		hasher := sha256.New()
		n, copyErr := io.CopyBuffer(hasher, f, buf)
		closeErr := f.Close()
		if copyErr != nil {
			return nil, 0, nil, fmt.Errorf("hash %q: %w", rawPath, copyErr)
		}
		if closeErr != nil {
			return nil, 0, nil, fmt.Errorf("close %q: %w", rawPath, closeErr)
		}

		meta := FileMeta{
			ID:     fmt.Sprintf("f-%d", i+1),
			Name:   safeName,
			Size:   n,
			SHA256: hex.EncodeToString(hasher.Sum(nil)),
		}
		prepared = append(prepared, preparedFile{Path: absPath, Meta: meta})
		names = append(names, safeName)
		totalBytes += n
	}
	return prepared, totalBytes, names, nil
}
