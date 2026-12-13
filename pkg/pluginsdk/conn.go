package pluginsdk

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"sync/atomic"
)

// DispatchFunc handles an incoming JSON-RPC 2.0 request or notification.
// Returning an *RPCError sends that exact error code/message; any other error
// is returned as CodeInternalError.
type DispatchFunc func(ctx context.Context, method string, params json.RawMessage) (any, error)

// Conn is a bidirectional Content-Length framed JSON-RPC 2.0 connection.
// Both the plugin server and TLAN host share Conn so nested peer-to-host and
// host-to-peer calls (e.g. host/requestConsent during plugin/invokeAction)
// execute concurrently without deadlocking.
type Conn struct {
	reader   *bufio.Reader
	writer   io.Writer
	dispatch DispatchFunc

	writeMu sync.Mutex

	pendingMu sync.Mutex
	pending   map[string]chan rpcReply
	closed    bool
	closeErr  error
	nextID    atomic.Int64

	done chan struct{}
	once sync.Once
}

type rpcReply struct {
	result json.RawMessage
	err    error
}

// NewConn constructs a Conn over r and w. Call Serve to process incoming frames.
func NewConn(r io.Reader, w io.Writer, dispatch DispatchFunc) *Conn {
	return &Conn{
		reader:   bufio.NewReaderSize(r, 64*1024),
		writer:   w,
		dispatch: dispatch,
		pending:  make(map[string]chan rpcReply),
		done:     make(chan struct{}),
	}
}

// Serve runs the read loop until EOF, read error, Close, or ctx cancellation.
func (c *Conn) Serve(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	defer c.closePending(io.EOF)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		if ctx.Err() != nil {
			c.closePending(ctx.Err())
			return ctx.Err()
		}
		raw, err := ReadFrame(c.reader)
		if err != nil {
			c.closePending(err)
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
				return nil
			}
			return err
		}
		var msg RPCMessage
		if err := json.Unmarshal(raw, &msg); err != nil {
			_ = c.writeMessage(RPCMessage{
				JSONRPC: JSONRPCVersion,
				Error:   &RPCError{Code: CodeParseError, Message: "invalid JSON: " + err.Error()},
			})
			continue
		}
		if msg.Method != "" {
			// Incoming request or notification; run concurrently so nested
			// outbound calls on the same Conn never block the read loop.
			m := msg
			wg.Add(1)
			go func() {
				defer wg.Done()
				c.handleIncoming(ctx, m)
			}()
			continue
		}
		c.handleResponse(msg)
	}
}

// Done is closed when Serve terminates.
func (c *Conn) Done() <-chan struct{} {
	return c.done
}

// Close terminates pending outbound calls and closes underlying io.Closer handles if any.
func (c *Conn) Close() error {
	c.closePending(io.EOF)
	if closer, ok := c.writer.(io.Closer); ok {
		_ = closer.Close()
	}
	return nil
}

// Call sends a JSON-RPC 2.0 request and waits for the matching response.
func (c *Conn) Call(ctx context.Context, method string, params any, result any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	idNum := c.nextID.Add(1)
	idKey := strconv.FormatInt(idNum, 10)
	idRaw := json.RawMessage(idKey)

	var paramsRaw json.RawMessage
	if params != nil {
		encoded, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("pluginsdk: marshal %s params: %w", method, err)
		}
		paramsRaw = encoded
	}

	ch := make(chan rpcReply, 1)
	c.pendingMu.Lock()
	if c.closed {
		err := c.closeErr
		if err == nil {
			err = io.EOF
		}
		c.pendingMu.Unlock()
		return err
	}
	c.pending[idKey] = ch
	c.pendingMu.Unlock()

	if err := c.writeMessage(RPCMessage{
		JSONRPC: JSONRPCVersion,
		ID:      idRaw,
		Method:  method,
		Params:  paramsRaw,
	}); err != nil {
		c.pendingMu.Lock()
		delete(c.pending, idKey)
		c.pendingMu.Unlock()
		return err
	}

	select {
	case reply := <-ch:
		if reply.err != nil {
			return reply.err
		}
		if result != nil && len(reply.result) > 0 && string(reply.result) != "null" {
			if err := json.Unmarshal(reply.result, result); err != nil {
				return fmt.Errorf("pluginsdk: decode %s result: %w", method, err)
			}
		}
		return nil
	case <-ctx.Done():
		c.pendingMu.Lock()
		delete(c.pending, idKey)
		c.pendingMu.Unlock()
		return ctx.Err()
	case <-c.done:
		return io.EOF
	}
}

// Notify sends a JSON-RPC 2.0 notification (no ID, no response expected).
func (c *Conn) Notify(method string, params any) error {
	var paramsRaw json.RawMessage
	if params != nil {
		encoded, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("pluginsdk: marshal %s params: %w", method, err)
		}
		paramsRaw = encoded
	}
	return c.writeMessage(RPCMessage{
		JSONRPC: JSONRPCVersion,
		Method:  method,
		Params:  paramsRaw,
	})
}

func (c *Conn) handleIncoming(ctx context.Context, msg RPCMessage) {
	isRequest := len(msg.ID) > 0 && string(msg.ID) != "null"
	if c.dispatch == nil {
		if isRequest {
			_ = c.writeMessage(RPCMessage{
				JSONRPC: JSONRPCVersion,
				ID:      msg.ID,
				Error:   &RPCError{Code: CodeMethodNotFound, Message: "method not found: " + msg.Method},
			})
		}
		return
	}
	res, err := c.dispatch(ctx, msg.Method, msg.Params)
	if !isRequest {
		return
	}
	if err != nil {
		var rpcErr *RPCError
		if !errors.As(err, &rpcErr) {
			rpcErr = &RPCError{Code: CodeInternalError, Message: err.Error()}
		}
		_ = c.writeMessage(RPCMessage{
			JSONRPC: JSONRPCVersion,
			ID:      msg.ID,
			Error:   rpcErr,
		})
		return
	}
	var resRaw json.RawMessage
	if res == nil {
		resRaw = json.RawMessage("null")
	} else {
		encoded, marshalErr := json.Marshal(res)
		if marshalErr != nil {
			_ = c.writeMessage(RPCMessage{
				JSONRPC: JSONRPCVersion,
				ID:      msg.ID,
				Error:   &RPCError{Code: CodeInternalError, Message: marshalErr.Error()},
			})
			return
		}
		resRaw = encoded
	}
	_ = c.writeMessage(RPCMessage{
		JSONRPC: JSONRPCVersion,
		ID:      msg.ID,
		Result:  resRaw,
	})
}

func (c *Conn) handleResponse(msg RPCMessage) {
	idKey := canonicalID(msg.ID)
	if idKey == "" {
		return
	}
	c.pendingMu.Lock()
	ch, ok := c.pending[idKey]
	if ok {
		delete(c.pending, idKey)
	}
	c.pendingMu.Unlock()
	if !ok {
		return
	}
	if msg.Error != nil {
		ch <- rpcReply{err: msg.Error}
		return
	}
	ch <- rpcReply{result: msg.Result}
}

func (c *Conn) writeMessage(msg RPCMessage) error {
	encoded, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return WriteFrame(c.writer, encoded)
}

func (c *Conn) closePending(err error) {
	c.once.Do(func() {
		if err == nil {
			err = io.EOF
		}
		c.pendingMu.Lock()
		c.closed = true
		c.closeErr = err
		for id, ch := range c.pending {
			ch <- rpcReply{err: err}
			delete(c.pending, id)
		}
		c.pendingMu.Unlock()
		close(c.done)
	})
}

func canonicalID(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var num int64
	if err := json.Unmarshal(raw, &num); err == nil {
		return strconv.FormatInt(num, 10)
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		return str
	}
	return string(raw)
}
