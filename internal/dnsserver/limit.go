package dnsserver

import (
	"net"
	"sync"
)

// Accept-level connection ceilings. The handler semaphore bounds concurrent
// query processing, not idle TCP/DoH connections: without this, a peer can
// hold fds and goroutines open by dripping queries under the idle timeout.
const (
	maxTCPConnections = 4096
	maxDoHConnections = 4096
)

// limitListener caps the number of accepted-but-unclosed connections. Accept
// blocks at the ceiling, letting the kernel backlog absorb the rest. Close
// unblocks a waiting Accept so http.Server/dns.Server shutdown cannot hang.
type limitListener struct {
	net.Listener
	sem    chan struct{}
	closed chan struct{}
	once   sync.Once
}

func limitConns(l net.Listener, n int) net.Listener {
	if l == nil || n <= 0 {
		return l
	}
	return &limitListener{Listener: l, sem: make(chan struct{}, n), closed: make(chan struct{})}
}

func (l *limitListener) acquire() error {
	select {
	case l.sem <- struct{}{}:
		return nil
	case <-l.closed:
		return net.ErrClosed
	}
}

func (l *limitListener) release() { <-l.sem }

func (l *limitListener) Accept() (net.Conn, error) {
	if err := l.acquire(); err != nil {
		return nil, err
	}
	c, err := l.Listener.Accept()
	if err != nil {
		l.release()
		return nil, err
	}
	return &limitConn{Conn: c, release: l.release}, nil
}

func (l *limitListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *limitConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}
