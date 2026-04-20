package connectors

import "errors"

// ErrWatchUnsupported is returned by Connector.Watch when the underlying
// SaaS does not expose an audit stream we can subscribe to. The server
// uses errors.Is to skip these connectors gracefully.
var ErrWatchUnsupported = errors.New("connector does not support audit stream")
