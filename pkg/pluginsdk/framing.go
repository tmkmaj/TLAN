package pluginsdk

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	maxHeaderLines = 32
	maxHeaderLine  = 4096
)

var (
	ErrFrameTooLarge = errors.New("pluginsdk: frame exceeds maximum allowed size")
	ErrInvalidHeader = errors.New("pluginsdk: invalid frame header")
)

// ReadFrame reads a single LSP-style Content-Length framed payload from r.
func ReadFrame(r *bufio.Reader) ([]byte, error) {
	if r == nil {
		return nil, errors.New("pluginsdk: reader is nil")
	}
	var contentLength int64 = -1
	for i := 0; i < maxHeaderLines; i++ {
		line, err := readHeaderLine(r)
		if err != nil {
			return nil, err
		}
		if line == "" {
			if contentLength < 0 {
				return nil, fmt.Errorf("%w: missing Content-Length header", ErrInvalidHeader)
			}
			body := make([]byte, contentLength)
			if _, err := io.ReadFull(r, body); err != nil {
				return nil, err
			}
			return body, nil
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return nil, fmt.Errorf("%w: malformed header %q", ErrInvalidHeader, line)
		}
		name := strings.TrimSpace(line[:colon])
		value := strings.TrimSpace(line[colon+1:])
		if strings.EqualFold(name, "Content-Length") {
			n, parseErr := strconv.ParseInt(value, 10, 64)
			if parseErr != nil || n <= 0 {
				return nil, fmt.Errorf("%w: invalid Content-Length %q", ErrInvalidHeader, value)
			}
			if n > MaxFrameSize {
				return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, n, MaxFrameSize)
			}
			contentLength = n
		}
	}
	return nil, fmt.Errorf("%w: too many header lines", ErrInvalidHeader)
}

func readHeaderLine(r *bufio.Reader) (string, error) {
	var buf []byte
	for {
		part, isPrefix, err := r.ReadLine()
		if err != nil {
			return "", err
		}
		if len(buf)+len(part) > maxHeaderLine {
			return "", fmt.Errorf("%w: header line exceeds %d bytes", ErrInvalidHeader, maxHeaderLine)
		}
		buf = append(buf, part...)
		if !isPrefix {
			return string(buf), nil
		}
	}
}

// WriteFrame writes a single LSP-style Content-Length framed payload to w.
func WriteFrame(w io.Writer, payload []byte) error {
	if w == nil {
		return errors.New("pluginsdk: writer is nil")
	}
	if len(payload) == 0 {
		return errors.New("pluginsdk: payload is empty")
	}
	if len(payload) > MaxFrameSize {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), MaxFrameSize)
	}
	header := fmt.Sprintf("Content-Length: %d\r\n\r\n", len(payload))
	if _, err := io.WriteString(w, header); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}
