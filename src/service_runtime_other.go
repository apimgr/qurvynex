//go:build !windows

package main

import "github.com/apimgr/qurvynex/src/server"

func runPlatformService(srv *server.Server) error { return srv.Start() }

func notifyWindowsServiceReady() {}
