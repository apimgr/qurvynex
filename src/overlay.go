// Startup wiring for the AI.md PART 31 overlay networks: the Tor hidden
// service (31.1, enabled by default) and the I2P eepsite (31.2, computed default).
//
// Both managers are built before the HTTP server so the scheduler's
// tor_health/i2p_health tasks and /server/healthz can see them, and both
// are started after it so their backend listeners have a handler to serve.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/i2p"
	"github.com/apimgr/shortner/src/paths"
	"github.com/apimgr/shortner/src/server"
	"github.com/apimgr/shortner/src/tor"
)

// overlayRef holds the running HTTP server for the overlay managers'
// serve hooks. It exists because a manager is constructed before the
// server (the server reports the managers' state at /server/healthz), yet
// its serve hook only ever fires after the server has been published here.
type overlayRef struct {
	mu  sync.Mutex
	srv *server.Server
	// logf receives serve-loop errors. Overlay failures are never fatal to
	// the clearnet server, so they are reported and nothing more.
	logf func(string, ...any)
}

// set publishes the server the serve hooks will use.
func (o *overlayRef) set(srv *server.Server) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.srv = srv
}

// server returns the published server, or nil when nothing has been
// published yet.
func (o *overlayRef) server() *server.Server {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.srv
}

// publish records the overlay's live address and begins serving its
// backend listener. A restart hands over a brand new listener on a new
// port, so this runs on every successful start of either provider.
func (o *overlayRef) publish(network server.OverlayNetwork, address string, ln net.Listener) {
	srv := o.server()
	if srv == nil || ln == nil {
		return
	}
	srv.SetOverlayHost(network, address)
	go func() {
		if err := srv.ServeOverlay(ln, network); err != nil && o.logf != nil {
			o.logf("%s: backend listener stopped: %v", network, err)
		}
	}()
}

// clear drops the overlay's address so nothing keeps advertising a
// service that is no longer running (Onion-Location, the footer block, the
// help page and the {onion_address} template variable all read it).
func (o *overlayRef) clear(network server.OverlayNetwork) {
	if srv := o.server(); srv != nil {
		srv.SetOverlayHost(network, "")
	}
}

// newOverlayManagers builds the Tor and I2P managers. Neither one touches
// the network or the filesystem here — that happens in startOverlays, once
// the HTTP server exists.
func newOverlayManagers(ctx context.Context, cfg *config.Config, p paths.Paths, ref *overlayRef, logf func(string, ...any)) (*tor.Manager, *i2p.Manager) {
	ref.logf = logf

	torDirs := tor.Dirs{Config: p.Config, Data: p.Data, Log: p.Logs}
	torManager := tor.NewManager(ctx, cfg.Server.Tor, torDirs, func(svc *tor.Service) {
		if svc == nil {
			ref.clear(server.OverlayTor)
			return
		}
		ref.publish(server.OverlayTor, svc.OnionAddress(), svc.BackendListener())
	}, logf)

	i2pDirs := i2p.Dirs{Config: p.Config, Data: p.Data, Log: p.Logs}
	i2pManager := i2p.NewManager(ctx, cfg.Server.I2P, i2pDirs, func(svc *i2p.Service) {
		if svc == nil {
			ref.clear(server.OverlayI2P)
			return
		}
		ref.publish(server.OverlayI2P, svc.EepsiteAddress(), svc.BackendListener())
	}, logf)

	return torManager, i2pManager
}

// startOverlays brings both networks up. Every failure here is an INFO or
// warning, never fatal: AI.md PART 31.1 makes a missing `tor` binary a
// normal, supported state, and PART 31.2 computes I2P's default from the
// runtime: off on hosts and on in containers, with operator settings first.
func startOverlays(binaryName string, torManager *tor.Manager, i2pManager *i2p.Manager) {
	var starts sync.WaitGroup
	starts.Add(2)
	go func() {
		defer starts.Done()
		if err := torManager.Start(); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.overlay.start_error", map[string]string{"binary_name": binaryName, "network": "Tor", "error": err.Error()}))
		}
	}()
	go func() {
		defer starts.Done()
		if err := i2pManager.Start(); err != nil && err != i2p.ErrDisabled {
			fmt.Fprintln(os.Stderr, cliTF("cli.overlay.start_error", map[string]string{"binary_name": binaryName, "network": "I2P", "error": err.Error()}))
		}
	}()
	starts.Wait()
}

// stopOverlays closes both managers and stops advertising their addresses.
func stopOverlays(ref *overlayRef, torManager *tor.Manager, i2pManager *i2p.Manager) {
	ref.clear(server.OverlayTor)
	ref.clear(server.OverlayI2P)
	_ = torManager.Close()
	_ = i2pManager.Close()
}

func startupURLsForResolver(srv *server.Server, cfg *config.Config) []string {
	var urls []string
	parts := strings.Split(strings.TrimSpace(cfg.Server.Port), ",")
	if len(parts) == 2 {
		if httpURL, ok := srv.BuildStartupURLVariant("http", strings.TrimSpace(parts[0]), ""); ok {
			urls = append(urls, httpURL)
		}
		if httpsURL, ok := srv.BuildStartupURLVariant("https", strings.TrimSpace(parts[1]), ""); ok {
			urls = append(urls, httpsURL)
		}
	} else if clearnet, ok := srv.BuildStartupURL(""); ok {
		urls = append(urls, clearnet)
	}
	return urls
}
