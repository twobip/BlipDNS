package dnsserver

import (
	"net"
	"testing"
	"time"
)

func TestLimitListenerCapsAccepts(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ll := limitConns(base, 1)
	defer ll.Close()

	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := ll.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	c1, err := net.Dial("tcp", ll.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	var a1 net.Conn
	select {
	case a1 = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("first connection not accepted")
	}

	c2, err := net.Dial("tcp", ll.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	select {
	case <-accepted:
		t.Fatal("second connection accepted past the cap")
	case <-time.After(150 * time.Millisecond):
	}

	a1.Close()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("second connection not accepted after release")
	}
}

func TestLimitListenerCloseUnblocksAccept(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ll := limitConns(base, 1)
	// Fill the single slot.
	c1, err := net.Dial("tcp", ll.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	a1, err := ll.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer a1.Close()

	errCh := make(chan error, 1)
	go func() {
		_, err := ll.Accept()
		errCh <- err
	}()
	// Give the goroutine time to block on the semaphore, then close.
	time.Sleep(50 * time.Millisecond)
	if err := ll.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("Accept returned nil error after Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not unblock on Close")
	}
}
