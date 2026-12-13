//go:build windows

package main

import (
	"errors"
	"sync"

	"github.com/apimgr/shortner/src/paths"
	"github.com/apimgr/shortner/src/server"
	"github.com/apimgr/shortner/src/signal"
	"golang.org/x/sys/windows/svc"
)

var windowsServiceState struct {
	sync.RWMutex
	ready chan struct{}
}

func runPlatformService(srv *server.Server) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !isService {
		return srv.Start()
	}
	ready := make(chan struct{}, 1)
	windowsServiceState.Lock()
	windowsServiceState.ready = ready
	windowsServiceState.Unlock()
	defer func() {
		windowsServiceState.Lock()
		windowsServiceState.ready = nil
		windowsServiceState.Unlock()
	}()
	return svc.Run(paths.InternalName, &serverService{server: srv, ready: ready})
}

func notifyWindowsServiceReady() {
	windowsServiceState.RLock()
	ready := windowsServiceState.ready
	windowsServiceState.RUnlock()
	if ready != nil {
		select {
		case ready <- struct{}{}:
		default:
		}
	}
}

type serverService struct {
	server *server.Server
	ready  <-chan struct{}
}

func (s *serverService) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	statuses <- svc.Status{State: svc.StartPending}
	finished := make(chan error, 1)
	go func() { finished <- s.server.Start() }()
	status := svc.Status{State: svc.StartPending, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptParamChange}
	for {
		select {
		case <-s.ready:
			status.State = svc.Running
			statuses <- status
			goto running
		case err := <-finished:
			return false, serviceExitCode(err)
		case request, ok := <-requests:
			if !ok {
				signal.Shutdown()
				return false, serviceExitCode(errors.New("service control channel closed"))
			}
			switch request.Cmd {
			case svc.Interrogate:
				statuses <- status
			case svc.Stop, svc.Shutdown:
				status.State = svc.StopPending
				statuses <- status
				signal.Shutdown()
				return false, serviceExitCode(<-finished)
			case svc.ParamChange:
				statuses <- status
			}
		}
	}

running:
	for {
		select {
		case err := <-finished:
			return false, serviceExitCode(err)
		case request, ok := <-requests:
			if !ok {
				signal.Shutdown()
				return false, serviceExitCode(errors.New("service control channel closed"))
			}
			switch request.Cmd {
			case svc.Interrogate:
				statuses <- status
			case svc.ParamChange:
				// Configuration changes are applied by the running file watcher.
				statuses <- status
			case svc.Stop, svc.Shutdown:
				status.State = svc.StopPending
				statuses <- status
				signal.Shutdown()
				return false, serviceExitCode(<-finished)
			}
		}
	}
}

func serviceExitCode(err error) uint32 {
	if err == nil {
		return 0
	}
	return 1
}
