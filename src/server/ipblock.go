// Allowlist, IP blocking, and abuse detection, per AI.md PART 11
// "Abuse Detection" and "IP Block Management".
package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/qurvynex/src/apperr"
	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/notify"
)

// BlockType distinguishes an auto-releasing block from an operator's
// permanent config-file entry, per AI.md PART 11 "Block Types".
type BlockType string

// Block types, per AI.md PART 11 "IP Block Management" -> "Block Types".
const (
	BlockTypeTemporary BlockType = "temporary"
	BlockTypePermanent BlockType = "permanent"
)

// IPBlock is one blocked address or range, per AI.md PART 11 "IP Block
// Data Model".
type IPBlock struct {
	IP           string     `json:"ip"`
	CIDR         string     `json:"cidr,omitempty"`
	Type         BlockType  `json:"type"`
	Reason       string     `json:"reason"`
	BlockedAt    time.Time  `json:"blocked_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	OffenseCount int        `json:"offense_count"`
	AutoBlocked  bool       `json:"auto_blocked"`
}

// AllowlistLookup answers "is this IP trusted?" from the parsed
// `server.security.allowlist` config. Entries are normalized to CIDR form
// by config.Validate before they reach here.
type AllowlistLookup struct {
	networks []*net.IPNet
}

// NewAllowlistLookup parses the configured allowlist. Entries that fail
// to parse were already dropped with a warning by config.Validate; any
// that still fail here are skipped rather than failing startup, per the
// Config Validation Rule.
func NewAllowlistLookup(entries []config.AllowlistEntry) *AllowlistLookup {
	l := &AllowlistLookup{}
	for _, e := range entries {
		if _, network, err := net.ParseCIDR(e.CIDR); err == nil {
			l.networks = append(l.networks, network)
		}
	}
	return l
}

// Contains reports whether ip falls inside any allowlisted range.
func (l *AllowlistLookup) Contains(ip string) bool {
	if l == nil || len(l.networks) == 0 {
		return false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, network := range l.networks {
		if network.Contains(parsed) {
			return true
		}
	}
	return false
}

// BlockStore holds permanent config blocks and persisted automatic temporary
// blocks. Permanent blocks remain config-only; temporary blocks survive a
// restart until expiry or allowlisting, per AI.md PART 11.
type BlockStore struct {
	mu        sync.RWMutex
	permanent []*net.IPNet
	reasons   map[string]string
	temporary map[string]IPBlock
	audit     *applog.AuditLogger
	db        db.Handle
	loadErr   error
}

// NewBlockStore builds configured permanent entries and restores active
// temporary blocks from the database when a handle is provided.
func NewBlockStore(entries []config.BlockedIPEntry, audit *applog.AuditLogger, databases ...db.Handle) *BlockStore {
	s := &BlockStore{
		reasons:   map[string]string{},
		temporary: map[string]IPBlock{},
		audit:     audit,
	}
	if len(databases) > 0 {
		s.db = databases[0]
	}
	for _, e := range entries {
		network, err := parseNetwork(e.CIDR)
		if err != nil {
			continue
		}
		s.permanent = append(s.permanent, network)
		s.reasons[network.String()] = e.Description
	}
	if s.db != nil {
		blocks, err := db.LoadIPBlocks(context.Background(), s.db, time.Now())
		if err != nil {
			s.loadErr = err
		} else {
			for _, persisted := range blocks {
				expires := persisted.ExpiresAt
				s.temporary[persisted.IP] = IPBlock{
					IP: persisted.IP, Type: BlockTypeTemporary, Reason: persisted.Reason,
					BlockedAt: persisted.BlockedAt, ExpiresAt: &expires,
					OffenseCount: persisted.OffenseCount, AutoBlocked: persisted.AutoBlocked,
				}
			}
		}
	}
	return s
}

// LoadError reports a failure to restore persisted automatic blocks.
func (s *BlockStore) LoadError() error {
	if s == nil {
		return errors.New("server: nil IP block store")
	}
	return s.loadErr
}

// parseNetwork parses a normalized CIDR entry.
func parseNetwork(cidr string) (*net.IPNet, error) {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	return network, nil
}

// Blocked reports whether ip is currently blocked, and by which entry.
// Expired temporary blocks are treated as released even before the
// scheduler sweep runs, so an expiry can never outlive its window.
func (s *BlockStore) Blocked(ip string, now time.Time) (IPBlock, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if block, ok := s.temporary[ip]; ok {
		if block.ExpiresAt == nil || block.ExpiresAt.After(now) {
			return block, true
		}
	}

	parsed := net.ParseIP(ip)
	if parsed == nil {
		return IPBlock{}, false
	}
	for _, network := range s.permanent {
		if network.Contains(parsed) {
			return IPBlock{
				IP:        ip,
				CIDR:      network.String(),
				Type:      BlockTypePermanent,
				Reason:    s.reasons[network.String()],
				BlockedAt: now,
			}, true
		}
	}
	return IPBlock{}, false
}

// BlockTemporarily adds (or extends) a temporary block and emits the
// `security.ip_blocked` audit event, per AI.md PART 11 "Audit Events".
func (s *BlockStore) BlockTemporarily(ip, reason string, duration time.Duration, now time.Time) error {
	expires := now.Add(duration)

	s.mu.Lock()
	previous := s.temporary[ip]
	block := IPBlock{
		IP:           ip,
		Type:         BlockTypeTemporary,
		Reason:       reason,
		BlockedAt:    now,
		ExpiresAt:    &expires,
		OffenseCount: previous.OffenseCount + 1,
		AutoBlocked:  true,
	}
	s.temporary[ip] = block
	s.mu.Unlock()
	if s.db != nil {
		if err := db.SaveIPBlock(context.Background(), s.db, db.IPBlockRecord{
			IP: ip, Reason: reason, BlockedAt: now.UTC(), ExpiresAt: expires.UTC(),
			OffenseCount: block.OffenseCount, AutoBlocked: true,
		}); err != nil {
			return err
		}
	}

	s.writeAudit("security.ip_blocked", ip, map[string]any{
		"reason":        reason,
		"duration":      duration.String(),
		"offense_count": block.OffenseCount,
	})
	return nil
}

// Unblock removes a temporary block and emits `security.ip_unblocked`.
// Permanent blocks are config-file state and are never removed here.
func (s *BlockStore) Unblock(ip, reason string) (bool, error) {
	s.mu.Lock()
	_, ok := s.temporary[ip]
	if ok && s.db != nil {
		if err := db.DeleteIPBlock(context.Background(), s.db, ip); err != nil {
			s.mu.Unlock()
			return false, err
		}
	}
	if ok {
		delete(s.temporary, ip)
	}
	s.mu.Unlock()

	if ok {
		s.writeAudit("security.ip_unblocked", ip, map[string]any{"reason": reason})
	}
	return ok, nil
}

// ReleaseExpired drops every temporary block whose window has passed and
// returns how many were released. The scheduler calls this every minute,
// per AI.md PART 11 "Auto-Release".
func (s *BlockStore) ReleaseExpired(now time.Time) (int, error) {
	s.mu.Lock()
	var expired []string
	for ip, block := range s.temporary {
		if block.ExpiresAt != nil && !block.ExpiresAt.After(now) {
			expired = append(expired, ip)
		}
	}
	var released []string
	for _, ip := range expired {
		if s.db != nil {
			if err := db.DeleteIPBlock(context.Background(), s.db, ip); err != nil {
				s.mu.Unlock()
				for _, done := range released {
					s.writeAudit("security.ip_unblocked", done, map[string]any{"reason": "block duration expired"})
				}
				return len(released), err
			}
		}
		delete(s.temporary, ip)
		released = append(released, ip)
	}
	s.mu.Unlock()

	for _, ip := range released {
		s.writeAudit("security.ip_unblocked", ip, map[string]any{"reason": "block duration expired"})
	}
	return len(expired), nil
}

// ReleaseAllowlisted drops temporary blocks for any IP that is now
// allowlisted — the second auto-release trigger in AI.md PART 11
// "Auto-Release".
func (s *BlockStore) ReleaseAllowlisted(allow *AllowlistLookup) (int, error) {
	if allow == nil {
		return 0, nil
	}
	s.mu.Lock()
	var released []string
	for ip := range s.temporary {
		if allow.Contains(ip) {
			released = append(released, ip)
		}
	}
	var removed []string
	for _, ip := range released {
		if s.db != nil {
			if err := db.DeleteIPBlock(context.Background(), s.db, ip); err != nil {
				s.mu.Unlock()
				for _, done := range removed {
					s.writeAudit("security.ip_unblocked", done, map[string]any{"reason": "ip added to allowlist"})
				}
				return len(removed), err
			}
		}
		delete(s.temporary, ip)
		removed = append(removed, ip)
	}
	s.mu.Unlock()

	for _, ip := range removed {
		s.writeAudit("security.ip_unblocked", ip, map[string]any{"reason": "ip added to allowlist"})
	}
	return len(removed), nil
}

// writeAudit appends one security audit entry, ignoring a nil logger so
// the store works in tests and in CLI contexts with no audit file open.
func (s *BlockStore) writeAudit(event, ip string, details map[string]any) {
	if s.audit == nil {
		return
	}
	_ = s.audit.Write(applog.Entry{
		Time:     time.Now().UTC(),
		Event:    event,
		Category: "security",
		Severity: applog.SeverityWarn,
		Actor:    applog.Actor{IP: ip},
		Target:   &applog.Target{Type: "ip", ID: ip},
		Details:  details,
		Result:   applog.ResultSuccess,
	})
}

// AbuseDetector counts requests per IP in a rolling window and triggers a
// temporary block once an IP exceeds the flood threshold, per AI.md
// PART 11 "Abuse Detection" -> "Request Flood": 10x the rate limit in a
// short burst from the same IP.
type AbuseDetector struct {
	limits       config.RateLimit
	duration     time.Duration
	mu           sync.Mutex
	ipClasses    map[string]map[rlClass][]time.Time
	ipGlobal     map[string][]time.Time
	tokenClasses map[string]map[rlClass][]time.Time
	lastSweep    time.Time
}

// NewAbuseDetector builds the always-on detector from configured endpoint
// limits. Its multiplier, global window, and block duration are fixed by
// AI.md PART 11.
func NewAbuseDetector(limits config.RateLimit) *AbuseDetector {
	return &AbuseDetector{
		limits: limits, duration: time.Hour,
		ipClasses:    make(map[string]map[rlClass][]time.Time),
		ipGlobal:     make(map[string][]time.Time),
		tokenClasses: make(map[string]map[rlClass][]time.Time),
	}
}

// Record counts a request for the IP and, when supplied, a valid-token
// identity. It reports threshold crossings for request floods and token abuse.
func (a *AbuseDetector) Record(ip, tokenIdentity string, class rlClass, now time.Time) (bool, bool) {
	if a == nil || ip == "" {
		return false, false
	}
	limit := a.limits.Read
	switch class {
	case rlWrite:
		limit = a.limits.Write
	case rlHealth:
		limit = a.limits.Health
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lastSweep.IsZero() || now.Sub(a.lastSweep) >= time.Minute {
		a.sweep(now)
		a.lastSweep = now
	}
	ipClassCrossed := recordAbuseCount(a.ipClasses, ip, class, now, time.Duration(limit.Window)*time.Second, limit.Requests*10)
	ipGlobalCrossed := recordAbuseGlobal(a.ipGlobal, ip, now, a.limits.GlobalBurst*10)
	tokenCrossed := false
	if strings.HasPrefix(tokenIdentity, "token:") {
		tokenCrossed = recordAbuseCount(a.tokenClasses, tokenIdentity, class, now, time.Minute, limit.Requests*10)
	}
	return ipClassCrossed || ipGlobalCrossed, tokenCrossed
}

func (a *AbuseDetector) sweep(now time.Time) {
	for key, classes := range a.ipClasses {
		pruneAbuseClasses(classes, now, a.limits)
		if len(classes) == 0 {
			delete(a.ipClasses, key)
		}
	}
	for key, classes := range a.tokenClasses {
		pruneAbuseClasses(classes, now, a.limits)
		if len(classes) == 0 {
			delete(a.tokenClasses, key)
		}
	}
	for key, events := range a.ipGlobal {
		pruned := pruneAbuseEvents(events, now.Add(-time.Minute))
		if len(pruned) == 0 {
			delete(a.ipGlobal, key)
		} else {
			a.ipGlobal[key] = pruned
		}
	}
}

func pruneAbuseClasses(classes map[rlClass][]time.Time, now time.Time, limits config.RateLimit) {
	for class, events := range classes {
		limit := limits.Read
		switch class {
		case rlWrite:
			limit = limits.Write
		case rlHealth:
			limit = limits.Health
		}
		window := time.Duration(limit.Window) * time.Second
		if window <= 0 {
			delete(classes, class)
			continue
		}
		pruned := pruneAbuseEvents(events, now.Add(-window))
		if len(pruned) == 0 {
			delete(classes, class)
		} else {
			classes[class] = pruned
		}
	}
}

func pruneAbuseEvents(events []time.Time, cutoff time.Time) []time.Time {
	first := 0
	for first < len(events) && !events[first].After(cutoff) {
		first++
	}
	if first == len(events) {
		return nil
	}
	if first > 0 {
		return append([]time.Time(nil), events[first:]...)
	}
	return events
}

func recordAbuseCount(counters map[string]map[rlClass][]time.Time, key string, class rlClass, now time.Time, window time.Duration, threshold int) bool {
	if window <= 0 || threshold <= 0 {
		return false
	}
	classes := counters[key]
	if classes == nil {
		classes = make(map[rlClass][]time.Time)
		counters[key] = classes
	}
	return appendAbuseEvent(classes, class, now, window, threshold)
}

func appendAbuseEvent(counters map[rlClass][]time.Time, class rlClass, now time.Time, window time.Duration, threshold int) bool {
	cutoff := now.Add(-window)
	events := counters[class]
	first := 0
	for first < len(events) && !events[first].After(cutoff) {
		first++
	}
	if first > 0 {
		events = append([]time.Time(nil), events[first:]...)
	}
	if len(events) <= threshold {
		events = append(events, now)
	}
	counters[class] = events
	return len(events) == threshold+1
}

func recordAbuseGlobal(counters map[string][]time.Time, key string, now time.Time, threshold int) bool {
	if threshold <= 0 {
		return false
	}
	events := counters[key]
	cutoff := now.Add(-time.Minute)
	first := 0
	for first < len(events) && !events[first].After(cutoff) {
		first++
	}
	if first > 0 {
		events = append([]time.Time(nil), events[first:]...)
	}
	if len(events) <= threshold {
		events = append(events, now)
	}
	counters[key] = events
	return len(events) == threshold+1
}

// BlockDuration is how long a flood block lasts.
func (a *AbuseDetector) BlockDuration() time.Duration {
	if a == nil {
		return 0
	}
	return a.duration
}

// allowlistMiddleware sets the allowlisted context flag (execution
// position 5), per AI.md PART 11 "IP Block Management" -> "Middleware".
// Downstream stages read it via IsAllowlisted; the auth middleware
// deliberately ignores it.
func (d *deps) allowlistMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowlisted := d.allowlist.Contains(d.resolver.ResolveClientIP(r))
		ctx := context.WithValue(r.Context(), ctxKeyAllowlisted, allowlisted)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// blocklistMiddleware rejects requests from blocklist matches and active IP
// blocks (execution position 6). Flood counting runs with rate limiting so
// it can classify requests before their 429 outcome is returned.
func (d *deps) blocklistMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) || d.blocks == nil {
			next.ServeHTTP(w, r)
			return
		}

		ip := d.resolver.ResolveClientIP(r)
		overlay := d.resolver != nil && d.resolver.OverlayOf(r) != OverlayNone
		if d.blocklists != nil && !overlay {
			if source := d.blocklists.MatchIP(ip); source != "" {
				d.blocklists.RecordMatch(source)
				sendBlocklistRejected(w, r, d.blocklistRejectMessage())
				return
			}
			source, err := d.blocklists.MatchRequest(r)
			if err != nil {
				sendError(w, r, apperr.New(apperr.CodeBadRequest))
				return
			}
			if source != "" {
				d.blocklists.RecordMatch(source)
				sendBlocklistRejected(w, r, d.blocklistRejectMessage())
				return
			}
		}
		now := time.Now()
		if _, blocked := d.blocks.Blocked(ip, now); blocked {
			// The response deliberately does not say the IP is blocked or
			// for how long — that is Tier 1 detail under the Public
			// Endpoint Safety Principle (AI.md PART 11).
			sendError(w, r, apperr.New(apperr.CodeForbidden))
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (d *deps) blocklistRejectMessage() string {
	if d == nil || d.runtimeConfig == nil {
		return ""
	}
	current := d.runtimeConfig.load(nil)
	if current == nil || current.Config == nil {
		return ""
	}
	return current.Config.Server.Security.Blocklists.RejectMessage
}

func sendBlocklistRejected(w http.ResponseWriter, r *http.Request, message string) {
	err := apperr.New(apperr.CodeForbidden)
	if message != "" {
		err = err.WithMessageKey("security.blocklists.reject_message", message)
	}
	sendError(w, r, err)
}

// notifyAbuseBlock raises the AI.md PART 17 `security_alert` event for an
// abuse-detection block. The blocked IP is an attacker address in an
// operator-only email, not visitor PII, so PART 17's own `{ip}` variable
// carries it verbatim.
func (d *deps) notifyAbuseBlock(ip string, now time.Time) {
	_ = d.notifier.Send(notify.EventSecurityAlert, map[string]string{
		"event": "IP blocked for request flooding",
		"ip":    ip,
		"details": fmt.Sprintf("%s exceeded the flood threshold and is blocked until %s.",
			ip, now.Add(d.abuse.BlockDuration()).UTC().Format(time.RFC3339)),
	})
}
