// Package signal implements OS signal handling and graceful-shutdown
// hooks shared by the server binary. See AI.md PART 8 "Signal Handling &
// Graceful Shutdown".
//
// The server registers its graceful-shutdown, log-reopen, and status-dump
// hooks without coupling this package to the server's subsystems. Start
// installs the OS signal handlers and returns immediately.
package signal

import (
	"os"
	"sync"
	"sync/atomic"
)

var (
	mu            sync.Mutex
	shutdownHooks []func()
	reopenHooks   []func()
	statusHooks   []func()
	exitCode      = 0
	shutdownOnce  sync.Once
	shutdownDone  atomic.Bool
)

// SetExitCode selects the process status used after graceful signal
// shutdown. It is used by staged updates so supervisors restart on 75.
func SetExitCode(code int) {
	mu.Lock()
	exitCode = code
	mu.Unlock()
}

func shutdownExitCode() int {
	mu.Lock()
	defer mu.Unlock()
	return exitCode
}

// ExitWithCode runs the registered graceful-shutdown hooks, then exits
// with code. The update scheduler uses 75 to request a supervised restart.
func ExitWithCode(code int) {
	SetExitCode(code)
	runShutdownHooks()
	os.Exit(code)
}

// Shutdown runs the registered graceful-shutdown hooks without exiting the
// process. Service hosts use it after receiving their platform stop request.
func Shutdown() {
	runShutdownHooks()
}

// ShutdownComplete reports whether every registered graceful-shutdown hook
// has finished. Service-host cleanup uses it to avoid closing resources twice.
func ShutdownComplete() bool { return shutdownDone.Load() }

// Register adds a hook run during graceful shutdown (SIGTERM/SIGINT/
// SIGQUIT/SIGRTMIN+3 on Unix, os.Interrupt on Windows). Hooks run in
// registration order.
func Register(fn func()) {
	mu.Lock()
	defer mu.Unlock()
	shutdownHooks = append(shutdownHooks, fn)
}

// RegisterLogReopen adds a hook run on SIGUSR1 (log rotation). Unix only —
// Windows never delivers SIGUSR1, so the hook simply never fires there.
func RegisterLogReopen(fn func()) {
	mu.Lock()
	defer mu.Unlock()
	reopenHooks = append(reopenHooks, fn)
}

// RegisterStatusDump adds a hook run on SIGUSR2 (status dump). Unix only —
// Windows never delivers SIGUSR2, so the hook simply never fires there.
func RegisterStatusDump(fn func()) {
	mu.Lock()
	defer mu.Unlock()
	statusHooks = append(statusHooks, fn)
}

// runShutdownHooks runs every registered shutdown hook, in order.
func runShutdownHooks() {
	shutdownOnce.Do(func() {
		mu.Lock()
		hooks := append([]func(){}, shutdownHooks...)
		mu.Unlock()
		for _, fn := range hooks {
			fn()
		}
		shutdownDone.Store(true)
	})
}

// runReopenHooks runs every registered log-reopen hook, in order.
func runReopenHooks() {
	mu.Lock()
	hooks := append([]func(){}, reopenHooks...)
	mu.Unlock()
	for _, fn := range hooks {
		fn()
	}
}

// runStatusHooks runs every registered status-dump hook, in order.
func runStatusHooks() {
	mu.Lock()
	hooks := append([]func(){}, statusHooks...)
	mu.Unlock()
	for _, fn := range hooks {
		fn()
	}
}
