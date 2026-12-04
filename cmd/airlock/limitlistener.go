package main

import (
	"net"
	"sync"
)

const maxProxyConns = 256

// limitListener caps concurrent accepted connections to maxProxyConns using a channel semaphore.
type limitListener struct {
	net.Listener
	sem chan struct{}
}

func newLimitListener(ln net.Listener, limit int) net.Listener {
	if limit <= 0 {
		limit = maxProxyConns
	}
	return &limitListener{
		Listener: ln,
		sem:      make(chan struct{}, limit),
	}
}

func (l *limitListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{
		Conn:    c,
		release: sync.OnceFunc(func() { <-l.sem }),
	}, nil
}

type limitConn struct {
	net.Conn
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}
