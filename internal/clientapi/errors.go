package clientapi

import (
	"fmt"
	"strings"
)

// HTTPError retains the response status so callers can distinguish revoked
// membership from a temporary outage without matching human-readable text.
type HTTPError struct {
	StatusCode int
	Message    string
}

func (e *HTTPError) Error() string { return "server error: " + e.Message }

// VersionMismatchError is returned when the server rejects a request with HTTP
// 426 Upgrade Required or when X-Server-Version is Major.Minor-incompatible
// with Client.AgentVersion. Error() always begins with "version_mismatch:" so
// clientui.ExplainLang formats it consistently.
type VersionMismatchError struct {
	ServerVersion string
	ClientVersion string
	Message       string
	StatusCode    int

	httpErr *HTTPError
}

func (e *VersionMismatchError) Error() string {
	if e == nil {
		return "version_mismatch: incompatible client version"
	}
	msg := strings.TrimSpace(e.Message)
	if strings.HasPrefix(strings.ToLower(msg), "version_mismatch:") {
		return msg
	}
	if msg != "" {
		return "version_mismatch: " + msg
	}
	if e.ClientVersion != "" && e.ServerVersion != "" {
		return fmt.Sprintf("version_mismatch: client %s is incompatible with server %s", e.ClientVersion, e.ServerVersion)
	}
	return "version_mismatch: incompatible client version"
}

func (e *VersionMismatchError) Unwrap() error {
	if e == nil || e.httpErr == nil {
		return nil
	}
	return e.httpErr
}

// AdminAPIError carries the stable admin error code and request ID returned by
// the public admin API envelope.
type AdminAPIError struct {
	StatusCode int
	Code       string
	Message    string
	RequestID  string
}

func (e *AdminAPIError) Error() string {
	if e == nil {
		return "admin API error"
	}
	if e.RequestID != "" {
		return "admin API error: " + e.Message + " (request " + e.RequestID + ")"
	}
	return "admin API error: " + e.Message
}

func (e *AdminAPIError) ErrorCode() string {
	if e == nil {
		return ""
	}
	return e.Code
}
