package socks5out

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestDialSOCKS5CancellationInterruptsHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ready := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var greeting [3]byte
		if _, err := io.ReadFull(conn, greeting[:]); err != nil {
			return
		}
		close(ready)
		<-release
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		conn, err := DialSOCKS5(ctx, listener.Addr().String(), "", "", "127.0.0.1:443")
		if conn != nil {
			conn.Close()
		}
		done <- err
	}()
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("handshake did not begin")
	}
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation not preserved: %v", err)
		}
		t.Logf("cancel-to-return: %v", time.Since(start))
	case <-time.After(time.Second):
		t.Fatal("cancelled handshake remained blocked")
	}
}

func TestDialSOCKS5ReturnedConnectionOutlivesContext(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var greeting [3]byte
		if _, err = io.ReadFull(c, greeting[:]); err != nil {
			return
		}
		if _, err = c.Write([]byte{5, 0}); err != nil {
			return
		}
		var connect [10]byte
		if _, err = io.ReadFull(c, connect[:]); err != nil {
			return
		}
		if _, err = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
			return
		}
		io.Copy(c, c)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := DialSOCKS5(ctx, listener.Addr().String(), "", "", "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { c.Close(); <-serverDone }()
	cancel()
	if err = c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var response [4]byte
	if _, err = io.ReadFull(c, response[:]); err != nil {
		t.Fatal(err)
	}
	if string(response[:]) != "ping" {
		t.Fatalf("unexpected response: %q", response)
	}
}
