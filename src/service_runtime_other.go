//go:build !windows

package main

import "github.com/apimgr/shortner/src/server"

func runPlatformService(srv *server.Server) error { return srv.Start() }

func notifyWindowsServiceReady() {}
