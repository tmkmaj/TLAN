package pluginsdk

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
)

// Handler is implemented by out-of-process TLAN plugins.
type Handler interface {
	Initialize(ctx context.Context, host *HostClient, params InitializeParams) (InitializeResult, error)
	ContextUpdate(ctx context.Context, host *HostClient, params ContextUpdateParams) error
	InvokeAction(ctx context.Context, host *HostClient, params InvokeActionParams) (InvokeActionResult, error)
	Shutdown(ctx context.Context) error
}

// HostClient allows a running plugin to invoke TLAN host callbacks.
type HostClient struct {
	conn *Conn
}

// RequestConsent asks the TLAN desktop host to prompt the user for consent
// (for example, before accepting an incoming file transfer or remote control).
func (h *HostClient) RequestConsent(ctx context.Context, req ConsentRequest) (ConsentResponse, error) {
	if h == nil || h.conn == nil {
		return ConsentResponse{}, errors.New("pluginsdk: host client is not connected")
	}
	var resp ConsentResponse
	if err := h.conn.Call(ctx, MethodHostRequestConsent, req, &resp); err != nil {
		return ConsentResponse{}, err
	}
	return resp, nil
}

// Notify sends a user-visible notification to the TLAN host.
func (h *HostClient) Notify(ctx context.Context, params NotifyParams) error {
	if h == nil || h.conn == nil {
		return errors.New("pluginsdk: host client is not connected")
	}
	return h.conn.Notify(MethodHostNotify, params)
}

// Progress reports task progress updates to the TLAN host UI.
func (h *HostClient) Progress(ctx context.Context, params ProgressParams) error {
	if h == nil || h.conn == nil {
		return errors.New("pluginsdk: host client is not connected")
	}
	return h.conn.Notify(MethodHostProgress, params)
}

// Server serves JSON-RPC 2.0 plugin methods over a framed reader/writer pair.
type Server struct {
	handler Handler
}

// NewServer creates a plugin RPC server wrapping handler.
func NewServer(handler Handler) *Server {
	return &Server{handler: handler}
}

// ServeStdio runs the plugin server on os.Stdin and os.Stdout.
// Plugins MUST write all diagnostic logs to os.Stderr so stdout stays strictly framed.
func (s *Server) ServeStdio(ctx context.Context) error {
	return s.Serve(ctx, os.Stdin, os.Stdout)
}

// Serve runs the plugin server over r and w until shutdown, EOF, or ctx cancellation.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	if s == nil || s.handler == nil {
		return errors.New("pluginsdk: handler is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var host *HostClient
	conn := NewConn(r, w, func(callCtx context.Context, method string, params json.RawMessage) (any, error) {
		switch method {
		case MethodInitialize:
			var p InitializeParams
			if len(params) > 0 && string(params) != "null" {
				if err := json.Unmarshal(params, &p); err != nil {
					return nil, &RPCError{Code: CodeInvalidParams, Message: "invalid initialize params: " + err.Error()}
				}
			}
			if p.APIVersion != 0 && p.APIVersion != APIVersion {
				return nil, &RPCError{Code: CodeInvalidParams, Message: "unsupported api_version"}
			}
			return s.handler.Initialize(callCtx, host, p)

		case MethodContextUpdate:
			var p ContextUpdateParams
			if len(params) > 0 && string(params) != "null" {
				if err := json.Unmarshal(params, &p); err != nil {
					return nil, &RPCError{Code: CodeInvalidParams, Message: "invalid contextUpdate params: " + err.Error()}
				}
			}
			if err := s.handler.ContextUpdate(callCtx, host, p); err != nil {
				return nil, err
			}
			return map[string]bool{"ok": true}, nil

		case MethodInvokeAction:
			var p InvokeActionParams
			if len(params) > 0 && string(params) != "null" {
				if err := json.Unmarshal(params, &p); err != nil {
					return nil, &RPCError{Code: CodeInvalidParams, Message: "invalid invokeAction params: " + err.Error()}
				}
			}
			return s.handler.InvokeAction(callCtx, host, p)

		case MethodShutdown:
			err := s.handler.Shutdown(callCtx)
			// Cancel serve loop cleanly after the response frame is written.
			defer cancel()
			if err != nil {
				return nil, err
			}
			return ShutdownResult{OK: true}, nil

		default:
			return nil, &RPCError{Code: CodeMethodNotFound, Message: "unknown method: " + method}
		}
	})
	host = &HostClient{conn: conn}

	err := conn.Serve(serveCtx)
	if errors.Is(err, context.Canceled) && ctx.Err() == nil {
		return nil
	}
	return err
}
