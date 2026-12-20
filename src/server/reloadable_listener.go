package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
)

type listenerBroker struct {
	listener    net.Listener
	done        chan struct{}
	serveErrors chan error
	mu          sync.RWMutex
	current     *listenerView
	once        sync.Once
}

type listenerView struct {
	broker *listenerBroker
	conns  chan net.Conn
	done   chan struct{}
	once   sync.Once
}

type httpEndpoint struct {
	broker      *listenerBroker
	mu          sync.Mutex
	current     *http.Server
	tlsEnabled  bool
	serveErrors chan error
}

func newHTTPSEndpoint(server *http.Server, listener net.Listener, serveErrors chan error) *httpEndpoint {
	return &httpEndpoint{
		broker:      newListenerBroker(listener, serveErrors),
		current:     server,
		tlsEnabled:  server != nil && server.TLSConfig != nil,
		serveErrors: serveErrors,
	}
}

func newListenerBroker(listener net.Listener, serveErrors chan error) *listenerBroker {
	broker := &listenerBroker{listener: listener, done: make(chan struct{}), serveErrors: serveErrors}
	go broker.acceptLoop()
	return broker
}

func (b *listenerBroker) newView() *listenerView {
	view := &listenerView{broker: b, conns: make(chan net.Conn, 256), done: make(chan struct{})}
	b.mu.Lock()
	previous := b.current
	b.current = view
	b.mu.Unlock()
	if previous != nil {
		previous.close()
	}
	return view
}

func (b *listenerBroker) acceptLoop() {
	for {
		conn, err := b.listener.Accept()
		if err != nil {
			select {
			case <-b.done:
				return
			default:
			}
			if b.serveErrors != nil {
				select {
				case b.serveErrors <- fmt.Errorf("server: accept %s: %w", b.listener.Addr(), err):
				default:
				}
			}
			b.close()
			return
		}
		b.mu.RLock()
		view := b.current
		b.mu.RUnlock()
		if view == nil {
			_ = conn.Close()
			continue
		}
		select {
		case view.conns <- conn:
		case <-view.done:
			_ = conn.Close()
		case <-b.done:
			_ = conn.Close()
			return
		}
	}
}

func (b *listenerBroker) close() {
	b.once.Do(func() {
		close(b.done)
		b.mu.Lock()
		view := b.current
		b.current = nil
		b.mu.Unlock()
		if view != nil {
			view.close()
		}
		_ = b.listener.Close()
	})
}

func (v *listenerView) Accept() (net.Conn, error) {
	select {
	case conn := <-v.conns:
		if conn == nil {
			return nil, net.ErrClosed
		}
		return conn, nil
	case <-v.done:
		return nil, net.ErrClosed
	}
}

func (v *listenerView) Close() error {
	v.close()
	return nil
}

func (v *listenerView) close() {
	v.once.Do(func() { close(v.done) })
}

func (v *listenerView) Addr() net.Addr { return v.broker.listener.Addr() }

func (e *httpEndpoint) start() {
	e.mu.Lock()
	server := e.current
	view := e.broker.newView()
	e.mu.Unlock()
	e.serve(server, view)
}

func (e *httpEndpoint) serve(server *http.Server, listener net.Listener) {
	go func() {
		var err error
		if server.TLSConfig != nil {
			err = server.ServeTLS(listener, "", "")
		} else {
			err = server.Serve(listener)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			select {
			case e.serveErrors <- fmt.Errorf("server: listen %s: %w", server.Addr, err):
			default:
			}
		}
	}()
}

func (e *httpEndpoint) swap(server *http.Server, ctx context.Context) error {
	e.mu.Lock()
	previous := e.current
	view := e.broker.newView()
	e.current = server
	e.mu.Unlock()
	e.serve(server, view)
	return previous.Shutdown(ctx)
}

func (e *httpEndpoint) shutdown(ctx context.Context) error {
	e.mu.Lock()
	server := e.current
	e.mu.Unlock()
	e.broker.close()
	return server.Shutdown(ctx)
}

func (e *httpEndpoint) activeServer() *http.Server {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.current
}
