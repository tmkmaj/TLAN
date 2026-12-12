package filetransfer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
)

func (e *Engine) handleIncomingConn(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(2 << 20)
		_ = tc.SetWriteBuffer(2 << 20)
	}
	e.mu.RLock()
	ioTimeout := e.opts.IOTimeout
	consentTimeout := e.opts.ConsentTimeout
	onOffer := e.opts.OnIncomingOffer
	e.mu.RUnlock()

	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	if err := readPreamble(conn); err != nil {
		return
	}
	msgType, payload, err := readFrame(conn, MaxControlFrameSize)
	if err != nil || msgType != MsgOffer {
		return
	}
	var offer OfferMessage
	if err := json.Unmarshal(payload, &offer); err != nil {
		_ = writeJSONFrame(conn, MsgDecision, DecisionMessage{
			Accepted:   false,
			ReasonCode: ReasonInvalidOffer,
			Message:    "invalid offer payload",
		})
		return
	}

	// Reject immediately if plugin is disabled/uninstalled.
	if !e.IsEnabled() {
		_ = writeJSONFrame(conn, MsgDecision, DecisionMessage{
			TransferID: offer.TransferID,
			Accepted:   false,
			ReasonCode: ReasonPluginNotInstalled,
			Message:    "The peer does not have this plugin installed",
		})
		return
	}

	if offer.PluginID != core.PluginIDFileTransfer || strings.TrimSpace(offer.TransferID) == "" ||
		len(offer.Files) == 0 || len(offer.Files) > MaxFilesPerOffer {
		_ = writeJSONFrame(conn, MsgDecision, DecisionMessage{
			TransferID: offer.TransferID,
			Accepted:   false,
			ReasonCode: ReasonInvalidOffer,
			Message:    "malformed file offer",
		})
		return
	}

	// Authenticate remote IP against the live PeerDirectory so a peer cannot
	// spoof another whitelisted member's DeviceID.
	remoteIP, err := extractRemoteIP(conn.RemoteAddr())
	if err != nil {
		_ = writeJSONFrame(conn, MsgDecision, DecisionMessage{
			TransferID: offer.TransferID,
			Accepted:   false,
			ReasonCode: ReasonUnauthorized,
			Message:    "unable to resolve remote IP",
		})
		return
	}

	e.mu.RLock()
	peerCtx := e.peerCtx.Clone()
	cfg := e.config.Clone()
	e.mu.RUnlock()

	senderPeer, authErr := verifyIncomingSender(peerCtx, remoteIP, offer)
	if authErr != nil {
		_ = writeJSONFrame(conn, MsgDecision, DecisionMessage{
			TransferID: offer.TransferID,
			Accepted:   false,
			ReasonCode: ReasonUnauthorized,
			Message:    authErr.Error(),
		})
		return
	}

	// Validate offered file metadata up front before prompting the user.
	sanitizedNames := make([]string, len(offer.Files))
	var totalBytes int64
	for i, meta := range offer.Files {
		if strings.TrimSpace(meta.ID) == "" || meta.Size < 0 {
			_ = writeJSONFrame(conn, MsgDecision, DecisionMessage{
				TransferID: offer.TransferID,
				Accepted:   false,
				ReasonCode: ReasonInvalidOffer,
				Message:    "invalid file metadata",
			})
			return
		}
		if err := core.ValidateSHA256Hex(strings.ToLower(strings.TrimSpace(meta.SHA256))); err != nil {
			_ = writeJSONFrame(conn, MsgDecision, DecisionMessage{
				TransferID: offer.TransferID,
				Accepted:   false,
				ReasonCode: ReasonInvalidOffer,
				Message:    "invalid file sha256",
			})
			return
		}
		safeName, err := SanitizeFilename(meta.Name)
		if err != nil {
			_ = writeJSONFrame(conn, MsgDecision, DecisionMessage{
				TransferID: offer.TransferID,
				Accepted:   false,
				ReasonCode: ReasonInvalidOffer,
				Message:    err.Error(),
			})
			return
		}
		sanitizedNames[i] = safeName
		totalBytes += meta.Size
	}

	senderName := strings.TrimSpace(senderPeer.Name)
	if senderName == "" {
		senderName = strings.TrimSpace(offer.SenderName)
	}
	if senderName == "" {
		senderName = offer.SenderDeviceID
	}

	transferCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopCancelWatch := context.AfterFunc(transferCtx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancelWatch()

	e.registerTransfer(TransferSnapshot{
		TransferID: offer.TransferID,
		Direction:  DirectionReceive,
		PeerID:     offer.SenderDeviceID,
		PeerName:   senderName,
		PeerIP:     remoteIP.String(),
		FileNames:  append([]string(nil), sanitizedNames...),
		TotalBytes: totalBytes,
		State:      StateWaitingConsent,
	}, cancel)

	// Consent or Auto-Accept Allowlist check.
	autoAccepted := false
	decision := DecisionReject
	if cfg.ShouldAutoAccept(offer.SenderDeviceID) {
		autoAccepted = true
		decision = DecisionAccept
	} else if onOffer != nil {
		consentCtx, consentCancel := context.WithTimeout(transferCtx, consentTimeout)
		var offerErr error
		decision, offerErr = onOffer(consentCtx, IncomingOffer{
			TransferID:       offer.TransferID,
			NetworkID:        offer.NetworkID,
			SenderDeviceID:   offer.SenderDeviceID,
			SenderName:       senderName,
			SenderIP:         remoteIP.String(),
			ReceiverDeviceID: offer.ReceiverDeviceID,
			Files:            append([]FileMeta(nil), offer.Files...),
			TotalBytes:       totalBytes,
		})
		consentCancel()
		if offerErr != nil {
			reason := ReasonRejected
			if errors.Is(offerErr, context.DeadlineExceeded) {
				reason = ReasonTimeout
			}
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_ = writeJSONFrame(conn, MsgDecision, DecisionMessage{
				TransferID: offer.TransferID,
				Accepted:   false,
				ReasonCode: reason,
				Message:    offerErr.Error(),
			})
			if snap, ok := e.updateTransfer(offer.TransferID, func(s *TransferSnapshot) {
				s.State = StateRejected
				s.ReasonCode = reason
				s.Error = offerErr.Error()
			}); ok {
				e.emitDone(snap)
			}
			return
		}
	}

	if decision == DecisionReject {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = writeJSONFrame(conn, MsgDecision, DecisionMessage{
			TransferID: offer.TransferID,
			Accepted:   false,
			ReasonCode: ReasonRejected,
			Message:    "transfer rejected by recipient",
		})
		if snap, ok := e.updateTransfer(offer.TransferID, func(s *TransferSnapshot) {
			s.State = StateRejected
			s.ReasonCode = ReasonRejected
		}); ok {
			e.emitDone(snap)
		}
		return
	}

	if decision == DecisionAcceptAndTrust {
		updatedCfg := e.Config().WithAddedAutoAcceptDevice(offer.SenderDeviceID)
		updatedCfg.AutoAcceptEnabled = true
		_ = e.UpdateConfig(updatedCfg)
		cfg = updatedCfg
	} else {
		// Reload latest config in case SaveDir changed while waiting for consent.
		cfg = e.Config()
	}

	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	if err := writeJSONFrame(conn, MsgDecision, DecisionMessage{
		TransferID:   offer.TransferID,
		Accepted:     true,
		AutoAccepted: autoAccepted,
	}); err != nil {
		if snap, ok := e.updateTransfer(offer.TransferID, func(s *TransferSnapshot) {
			s.State = StateFailed
			s.Error = err.Error()
		}); ok {
			e.emitDone(snap)
		}
		return
	}

	if snap, ok := e.updateTransfer(offer.TransferID, func(s *TransferSnapshot) {
		s.State = StateTransferring
		s.AutoAccepted = autoAccepted
	}); ok {
		e.emitProgress(snap)
	}

	saveDir := strings.TrimSpace(cfg.SaveDir)
	if saveDir == "" {
		saveDir = DefaultSaveDir()
	}
	if err := os.MkdirAll(saveDir, 0o755); err != nil {
		if snap, ok := e.updateTransfer(offer.TransferID, func(s *TransferSnapshot) {
			s.State = StateFailed
			s.Error = fmt.Sprintf("create save directory: %v", err)
		}); ok {
			e.emitDone(snap)
		}
		return
	}

	safeTransferID := sanitizeIDToken(offer.TransferID)
	startTime := time.Now()
	var totalDone int64
	lastEmit := time.Time{}
	var savedPaths []string

	for idx, meta := range offer.Files {
		safeName := sanitizedNames[idx]
		savedPath, savedName, fileErr := e.receiveSingleFile(
			transferCtx, conn, saveDir, safeTransferID, idx, meta, safeName, ioTimeout,
			func(delta int64) {
				totalDone += delta
				now := time.Now()
				if now.Sub(lastEmit) >= 100*time.Millisecond || totalDone == totalBytes {
					lastEmit = now
					elapsed := now.Sub(startTime).Seconds()
					var speed int64
					if elapsed > 0 {
						speed = int64(float64(totalDone) / elapsed)
					}
					if snap, ok := e.updateTransfer(offer.TransferID, func(s *TransferSnapshot) {
						s.DoneBytes = totalDone
						s.SpeedBPS = speed
					}); ok {
						e.emitProgress(snap)
					}
				}
			},
		)
		if fileErr != nil {
			finalState := StateFailed
			if errors.Is(fileErr, ErrTransferCanceled) || transferCtx.Err() != nil {
				finalState = StateCanceled
			}
			if snap, ok := e.updateTransfer(offer.TransferID, func(s *TransferSnapshot) {
				s.State = finalState
				s.DoneBytes = totalDone
				s.SavedPaths = append([]string(nil), savedPaths...)
				s.Error = fileErr.Error()
			}); ok {
				e.emitDone(snap)
			}
			return
		}
		savedPaths = append(savedPaths, savedPath)
		_ = savedName
	}

	elapsed := time.Since(startTime).Seconds()
	var finalSpeed int64
	if elapsed > 0 {
		finalSpeed = int64(float64(totalDone) / elapsed)
	}
	if snap, ok := e.updateTransfer(offer.TransferID, func(s *TransferSnapshot) {
		s.State = StateCompleted
		s.DoneBytes = totalDone
		s.SpeedBPS = finalSpeed
		s.SavedPaths = append([]string(nil), savedPaths...)
	}); ok {
		e.emitDone(snap)
	}
}

func (e *Engine) receiveSingleFile(
	ctx context.Context,
	conn net.Conn,
	saveDir string,
	safeTransferID string,
	idx int,
	meta FileMeta,
	safeName string,
	ioTimeout time.Duration,
	onBytes func(delta int64),
) (finalPath string, savedName string, err error) {
	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	msgType, payload, err := readFrame(conn, MaxControlFrameSize)
	if err != nil {
		if ctx.Err() != nil {
			return "", "", ErrTransferCanceled
		}
		return "", "", fmt.Errorf("read FILE_START for %q: %w", safeName, err)
	}
	if msgType == MsgCancel {
		return "", "", ErrTransferCanceled
	}
	if msgType != MsgFileStart {
		return "", "", fmt.Errorf("expected FILE_START (0x03), got 0x%02x", msgType)
	}
	var startMsg FileStartMessage
	if err := json.Unmarshal(payload, &startMsg); err != nil {
		return "", "", fmt.Errorf("decode FILE_START: %w", err)
	}
	if startMsg.FileID != meta.ID || startMsg.Size != meta.Size || !strings.EqualFold(startMsg.SHA256, meta.SHA256) {
		return "", "", fmt.Errorf("FILE_START metadata mismatch for %q", safeName)
	}

	partName := fmt.Sprintf("%s.%s.%d.part", safeName, safeTransferID, idx)
	partPath := filepath.Join(saveDir, partName)
	partFile, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", "", fmt.Errorf("create partial file: %w", err)
	}
	removePart := true
	defer func() {
		if partFile != nil {
			_ = partFile.Close()
		}
		if removePart {
			_ = os.Remove(partPath)
		}
	}()

	hasher := sha256.New()
	var received int64

	for {
		if ctx.Err() != nil {
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_ = writeJSONFrame(conn, MsgCancel, CancelMessage{TransferID: startMsg.TransferID, Reason: "canceled by receiver"})
			return "", "", ErrTransferCanceled
		}
		_ = conn.SetDeadline(time.Now().Add(ioTimeout))
		mType, mPayload, rErr := readFrame(conn, MaxChunkFrameSize)
		if rErr != nil {
			if ctx.Err() != nil {
				return "", "", ErrTransferCanceled
			}
			return "", "", fmt.Errorf("read chunk for %q: %w", safeName, rErr)
		}
		switch mType {
		case MsgCancel:
			return "", "", ErrTransferCanceled
		case MsgFileChunk:
			fileIdx, chunkData, pErr := parseChunkFrame(mPayload)
			if pErr != nil {
				return "", "", pErr
			}
			if fileIdx != uint32(idx) {
				return "", "", fmt.Errorf("chunk file index %d does not match expected %d", fileIdx, idx)
			}
			if received+int64(len(chunkData)) > meta.Size {
				_ = writeJSONFrame(conn, MsgFileAck, FileAckMessage{
					TransferID: startMsg.TransferID,
					FileID:     meta.ID,
					OK:         false,
					Error:      "received bytes exceed declared file size",
				})
				return "", "", fmt.Errorf("file %q exceeded declared size %d", safeName, meta.Size)
			}
			if len(chunkData) > 0 {
				if _, wErr := partFile.Write(chunkData); wErr != nil {
					return "", "", fmt.Errorf("write partial file %q: %w", safeName, wErr)
				}
				_, _ = hasher.Write(chunkData)
				received += int64(len(chunkData))
				if onBytes != nil {
					onBytes(int64(len(chunkData)))
				}
			}
		case MsgFileEnd:
			var endMsg FileEndMessage
			if err := json.Unmarshal(mPayload, &endMsg); err != nil {
				return "", "", fmt.Errorf("decode FILE_END: %w", err)
			}
			if endMsg.FileID != meta.ID {
				return "", "", fmt.Errorf("FILE_END file_id mismatch: got %q, want %q", endMsg.FileID, meta.ID)
			}
			if received != meta.Size {
				_ = writeJSONFrame(conn, MsgFileAck, FileAckMessage{
					TransferID: startMsg.TransferID,
					FileID:     meta.ID,
					OK:         false,
					Error:      fmt.Sprintf("size mismatch: got %d, want %d", received, meta.Size),
				})
				return "", "", fmt.Errorf("file %q size mismatch: got %d, want %d", safeName, received, meta.Size)
			}

			syncErr := partFile.Sync()
			closeErr := partFile.Close()
			partFile = nil
			if syncErr != nil {
				return "", "", fmt.Errorf("sync partial file %q: %w", safeName, syncErr)
			}
			if closeErr != nil {
				return "", "", fmt.Errorf("close partial file %q: %w", safeName, closeErr)
			}

			actualSHA := hex.EncodeToString(hasher.Sum(nil))
			expectedSHA := strings.ToLower(strings.TrimSpace(meta.SHA256))
			if actualSHA != expectedSHA || (endMsg.SHA256 != "" && !strings.EqualFold(endMsg.SHA256, actualSHA)) {
				_ = writeJSONFrame(conn, MsgFileAck, FileAckMessage{
					TransferID:     startMsg.TransferID,
					FileID:         meta.ID,
					OK:             false,
					SHA256Verified: false,
					Error:          "sha256 checksum mismatch",
				})
				return "", "", fmt.Errorf("file %q sha256 mismatch: got %s, want %s", safeName, actualSHA, expectedSHA)
			}

			e.savePathMu.Lock()
			finalPath, savedName, resolveErr := ResolveUniquePath(saveDir, safeName)
			var renameErr error
			if resolveErr == nil {
				renameErr = os.Rename(partPath, finalPath)
			}
			e.savePathMu.Unlock()

			if resolveErr != nil {
				_ = writeJSONFrame(conn, MsgFileAck, FileAckMessage{
					TransferID: startMsg.TransferID,
					FileID:     meta.ID,
					OK:         false,
					Error:      resolveErr.Error(),
				})
				return "", "", resolveErr
			}
			if renameErr != nil {
				_ = writeJSONFrame(conn, MsgFileAck, FileAckMessage{
					TransferID: startMsg.TransferID,
					FileID:     meta.ID,
					OK:         false,
					Error:      renameErr.Error(),
				})
				return "", "", fmt.Errorf("commit file %q: %w", safeName, renameErr)
			}
			removePart = false

			_ = conn.SetWriteDeadline(time.Now().Add(ioTimeout))
			if err := writeJSONFrame(conn, MsgFileAck, FileAckMessage{
				TransferID:     startMsg.TransferID,
				FileID:         meta.ID,
				OK:             true,
				SHA256Verified: true,
				SavedName:      savedName,
			}); err != nil {
				return finalPath, savedName, fmt.Errorf("send FILE_ACK for %q: %w", safeName, err)
			}
			return finalPath, savedName, nil

		default:
			return "", "", fmt.Errorf("unexpected frame type 0x%02x while receiving %q", mType, safeName)
		}
	}
}

func extractRemoteIP(addr net.Addr) (netip.Addr, error) {
	if addr == nil {
		return netip.Addr{}, errors.New("missing remote address")
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, err
	}
	return ip.Unmap(), nil
}

func verifyIncomingSender(peerCtx PeerContext, remoteIP netip.Addr, offer OfferMessage) (clientapi.Device, error) {
	if peerCtx.NetworkID != "" && offer.NetworkID != peerCtx.NetworkID {
		return clientapi.Device{}, errors.New("network_id mismatch")
	}
	if peerCtx.LocalDeviceID != "" && offer.ReceiverDeviceID != peerCtx.LocalDeviceID {
		return clientapi.Device{}, errors.New("receiver_device_id mismatch")
	}
	for _, peer := range peerCtx.Peers {
		if peer.ID != offer.SenderDeviceID {
			continue
		}
		peerIP, err := netip.ParseAddr(strings.TrimSpace(peer.VirtualIP))
		if err != nil {
			return clientapi.Device{}, errors.New("peer has invalid virtual IP")
		}
		if peerIP.Unmap() != remoteIP.Unmap() {
			return clientapi.Device{}, fmt.Errorf("sender IP %s does not match device %s (%s)", remoteIP, peer.ID, peerIP)
		}
		return peer, nil
	}
	return clientapi.Device{}, fmt.Errorf("unknown sender device %q", offer.SenderDeviceID)
}

func sanitizeIDToken(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
		if b.Len() >= 32 {
			break
		}
	}
	if b.Len() == 0 {
		return randomHex(6)
	}
	return b.String()
}
