package hbb

import (
	"errors"
	"fmt"
	"io"
	"net"
)

// Tunnel runs a single port-forward session: it logs in to the peer as a
// port-forward connection, then pipes raw bytes bidirectionally.
type Tunnel struct {
	conn *Conn
}

func NewTunnel(opts DialOpts, host string, port int32) (*Tunnel, error) {
	result, err := DialTunnel(opts, host, port, false)
	if err != nil {
		return nil, err
	}
	return result.Legacy, nil
}

// Pipe owns both streams. Closing local must interrupt pending reads and writes.
func (t *Tunnel) Pipe(local io.ReadWriteCloser) error {
	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(local, t.conn.sc)
		errCh <- copyErr(err, "peer")
	}()
	go func() {
		_, err := io.Copy(t.conn.sc, local)
		errCh <- copyErr(err, "local")
	}()
	first := <-errCh
	_ = t.Close()
	_ = local.Close()
	<-errCh
	return first
}

func (t *Tunnel) Close() error {
	return t.conn.Close()
}

func copyErr(err error, side string) error {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return fmt.Errorf("%s side: %w", side, err)
}
