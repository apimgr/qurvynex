package server

import (
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/fqdn"
)

type domainSample struct {
	time       time.Time
	timestamps []time.Time
	origins    map[string]time.Time
}

const maxLearnedDomains = 256

type domainLearningState struct {
	mu           sync.RWMutex
	enabled      bool
	liveReload   bool
	logChanges   bool
	minSamples   int
	sampleWindow time.Duration
	devMode      bool
	projectName  string
	learned      map[string]domainSample
	base         string
	wildcard     string
	primary      string
	lastProto    string
	logger       func(string)
}

func (r *ProxyResolver) ConfigureDomainLearning(settings config.URLDetection, devMode bool, projectName string, logger func(string)) {
	window, err := time.ParseDuration(settings.SampleWindow)
	if err != nil || window <= 0 {
		window = 5 * time.Minute
	}
	minimum := settings.MinSamples
	if minimum <= 0 {
		minimum = 3
	}
	r.domainLearning.mu.Lock()
	r.domainLearning.enabled = settings.Learning
	r.domainLearning.liveReload = settings.LiveReload
	r.domainLearning.logChanges = settings.LogChanges
	r.domainLearning.minSamples = minimum
	r.domainLearning.sampleWindow = window
	r.domainLearning.devMode = devMode
	r.domainLearning.projectName = projectName
	r.domainLearning.learned = make(map[string]domainSample)
	r.domainLearning.base = ""
	r.domainLearning.wildcard = ""
	r.domainLearning.primary = ""
	r.domainLearning.lastProto = ""
	r.domainLearning.logger = logger
	r.domainLearning.recomputeLocked(time.Now(), fqdn.GetAllDomains())
	r.domainLearning.mu.Unlock()
}

func (r *ProxyResolver) observeTrustedURL(host, proto, port string) {
	if host == "" {
		return
	}
	d := &r.domainLearning
	d.mu.Lock()
	explicit := fqdn.GetAllDomains()
	var messages []string
	if d.enabled && d.liveReload && len(explicit) < 2 && fqdn.IsValidHost(host, d.devMode, d.projectName) {
		if len(explicit) == 1 && host != explicit[0] && !isSubdomainOf(host, explicit[0]) {
			d.mu.Unlock()
			return
		}
		now := time.Now()
		sample, exists := d.learned[host]
		if sample.origins == nil {
			sample.origins = make(map[string]time.Time)
		}
		if origin, ok := canonicalOrigin(proto, host, port); ok {
			sample.origins[origin] = now
		}
		if !exists && len(d.learned) >= maxLearnedDomains {
			d.evictOldestLearnedLocked()
		}
		cutoff := now.Add(-d.sampleWindow)
		firstCurrent := 0
		for firstCurrent < len(sample.timestamps) && sample.timestamps[firstCurrent].Before(cutoff) {
			firstCurrent++
		}
		if firstCurrent > 0 {
			sample.timestamps = append([]time.Time(nil), sample.timestamps[firstCurrent:]...)
		}
		if len(sample.timestamps) == d.minSamples {
			sample.timestamps = sample.timestamps[1:]
		}
		sample.timestamps = append(sample.timestamps, now)
		sample.time = now
		d.learned[host] = sample
		oldBase, oldWildcard, oldPrimary := d.base, d.wildcard, d.primary
		d.recomputeLocked(now, explicit)
		if oldBase != "" && d.base != oldBase {
			messages = append(messages, "conflicting URL domain detected; using most recent base "+d.base)
		}
		if oldBase != d.base {
			messages = append(messages, "detected URL base domain: "+d.base)
		}
		if oldWildcard != d.wildcard && d.wildcard != "" {
			messages = append(messages, "inferred URL wildcard: "+d.wildcard)
		}
		if oldPrimary != d.primary && d.primary != "" {
			messages = append(messages, "updated primary URL host: "+d.primary)
		}
	}
	if proto != "" && proto != d.lastProto {
		if d.lastProto == "" {
			messages = append(messages, "detected reverse-proxy protocol: "+proto)
		} else {
			messages = append(messages, "reverse-proxy protocol changed from "+d.lastProto+" to "+proto)
		}
		d.lastProto = proto
	}
	logger, enabled := d.logger, d.logChanges
	d.mu.Unlock()
	if enabled && logger != nil {
		for _, message := range messages {
			logger(message)
		}
	}
}

func (d *domainLearningState) recomputeLocked(now time.Time, explicit []string) {
	cutoff := now.Add(-d.sampleWindow)
	for host, sample := range d.learned {
		firstCurrent := 0
		for firstCurrent < len(sample.timestamps) && sample.timestamps[firstCurrent].Before(cutoff) {
			firstCurrent++
		}
		if firstCurrent == len(sample.timestamps) {
			delete(d.learned, host)
			continue
		}
		for origin, observed := range sample.origins {
			if observed.Before(cutoff) {
				delete(sample.origins, origin)
			}
		}
		if firstCurrent > 0 {
			sample.timestamps = append([]time.Time(nil), sample.timestamps[firstCurrent:]...)
			d.learned[host] = sample
		}
	}
	d.base, d.wildcard, d.primary = "", "", ""
	if len(explicit) > 0 {
		d.primary = explicit[0]
		firstBase := effectiveBase(explicit[0])
		if len(explicit) == 1 {
			d.base = firstBase
		} else {
			allSame := firstBase != ""
			for _, host := range explicit[1:] {
				if effectiveBase(host) != firstBase {
					allSame = false
					break
				}
			}
			if allSame {
				d.base = firstBase
				d.wildcard = "*." + firstBase
			}
		}
	} else if len(d.learned) > 0 {
		counts := make(map[string]int)
		latest := make(map[string]time.Time)
		for host, sample := range d.learned {
			base := effectiveBase(host)
			if base == "" {
				continue
			}
			if counts[base] < d.minSamples {
				remaining := d.minSamples - counts[base]
				if len(sample.timestamps) >= remaining {
					counts[base] = d.minSamples
				} else {
					counts[base] += len(sample.timestamps)
				}
			}
			if sample.time.After(latest[base]) {
				latest[base] = sample.time
			}
		}
		bases := make([]string, 0, len(latest))
		for base := range latest {
			bases = append(bases, base)
		}
		sort.Slice(bases, func(i, j int) bool { return latest[bases[i]].After(latest[bases[j]]) })
		if len(bases) > 0 {
			d.base = bases[0]
			d.primary = mostFrequentHost(d.learned, d.base)
			if counts[d.base] >= d.minSamples && distinctHosts(d.learned, d.base) >= 2 {
				d.wildcard = "*." + d.base
			}
		}
	} else {
		return
	}
	if len(explicit) == 1 && d.base != "" {
		for host, sample := range d.learned {
			if len(sample.timestamps) >= d.minSamples && host != explicit[0] && isSubdomainOf(host, explicit[0]) {
				d.wildcard = "*." + d.base
				break
			}
		}
	}
}

func effectiveBase(host string) string {
	base, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return base
}

func isSubdomainOf(host, base string) bool {
	return host != base && strings.HasSuffix(host, "."+base) && effectiveBase(host) == effectiveBase(base)
}

func distinctHosts(samples map[string]domainSample, base string) int {
	count := 0
	for host := range samples {
		if effectiveBase(host) == base {
			count++
		}
	}
	return count
}

func mostFrequentHost(samples map[string]domainSample, base string) string {
	hosts := make([]string, 0, len(samples))
	for host := range samples {
		if effectiveBase(host) == base && host != "www."+base {
			hosts = append(hosts, host)
		}
	}
	if len(hosts) == 0 {
		return base
	}
	sort.Slice(hosts, func(i, j int) bool {
		if len(samples[hosts[i]].timestamps) != len(samples[hosts[j]].timestamps) {
			return len(samples[hosts[i]].timestamps) > len(samples[hosts[j]].timestamps)
		}
		if !samples[hosts[i]].time.Equal(samples[hosts[j]].time) {
			return samples[hosts[i]].time.After(samples[hosts[j]].time)
		}
		return hosts[i] < hosts[j]
	})
	return hosts[0]
}

func (d *domainLearningState) evictOldestLearnedLocked() {
	oldestHost := ""
	var oldest time.Time
	for host, sample := range d.learned {
		if oldestHost == "" || sample.time.Before(oldest) {
			oldestHost, oldest = host, sample.time
		}
	}
	if oldestHost != "" {
		delete(d.learned, oldestHost)
	}
}

func (d *domainLearningState) AllowsHost(host string, explicit []string) bool {
	d.mu.Lock()
	d.recomputeLocked(time.Now(), explicit)
	defer d.mu.Unlock()
	for _, domain := range explicit {
		if host == domain {
			return true
		}
	}
	if _, ok := d.learned[host]; ok {
		return true
	}
	return d.wildcard != "" && host != d.base && effectiveBase(host) == d.base
}

func (r *ProxyResolver) KnownDomains() []string {
	known := fqdn.GetAllDomains()
	d := &r.domainLearning
	d.mu.Lock()
	d.recomputeLocked(time.Now(), known)
	for host := range d.learned {
		known = append(known, host)
	}
	d.mu.Unlock()
	sort.Strings(known)
	return compactStrings(known)
}

func (r *ProxyResolver) ConfiguredDomains() []string {
	return fqdn.GetAllDomains()
}

func (r *ProxyResolver) LearnedDomains() []string {
	d := &r.domainLearning
	d.mu.RLock()
	defer d.mu.RUnlock()
	learned := make([]string, 0, len(d.learned))
	for host := range d.learned {
		learned = append(learned, host)
	}
	sort.Strings(learned)
	return learned
}

func (r *ProxyResolver) IsLearnedCORSOrigin(raw string) bool {
	origin, ok := parseCORSOrigin(raw)
	if !ok {
		return false
	}
	parsed, _ := url.Parse(origin)
	host := parsed.Hostname()
	d := &r.domainLearning
	d.mu.Lock()
	defer d.mu.Unlock()
	d.recomputeLocked(time.Now(), fqdn.GetAllDomains())
	sample, exists := d.learned[host]
	if !exists {
		return false
	}
	_, exists = sample.origins[origin]
	return exists
}

func parseCORSOrigin(raw string) (string, bool) {
	origin, err := url.Parse(raw)
	if err != nil || origin.Opaque != "" || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return "", false
	}
	return canonicalOrigin(origin.Scheme, origin.Hostname(), origin.Port())
}

func canonicalOrigin(scheme, host, port string) (string, bool) {
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || strings.ContainsAny(host, " /\\@?#") {
		return "", false
	}
	if port != "" {
		parsedPort, err := strconv.Atoi(port)
		if err != nil || parsedPort < 1 || parsedPort > 65535 {
			return "", false
		}
		if (scheme == "http" && parsedPort == 80) || (scheme == "https" && parsedPort == 443) {
			port = ""
		} else {
			port = strconv.Itoa(parsedPort)
		}
	}
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port != "" {
		authority = net.JoinHostPort(host, port)
	}
	return scheme + "://" + authority, true
}

func (r *ProxyResolver) StartupHost(fallback string) string {
	d := &r.domainLearning
	d.mu.RLock()
	primary := d.primary
	d.mu.RUnlock()
	if primary != "" {
		return primary
	}
	return fallback
}

func (r *ProxyResolver) IsKnownCORSOrigin(raw string) bool {
	origin, err := url.Parse(raw)
	if err != nil || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" || (origin.Scheme != "http" && origin.Scheme != "https") {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(origin.Hostname(), "."))
	d := &r.domainLearning
	d.mu.RLock()
	devMode, projectName := d.devMode, d.projectName
	d.mu.RUnlock()
	if !fqdn.IsValidHost(host, devMode, projectName) {
		return false
	}
	domains := r.KnownDomains()
	for _, domain := range domains {
		if host == domain {
			return true
		}
	}
	d.mu.RLock()
	wildcard, base := d.wildcard, d.base
	d.mu.RUnlock()
	return wildcard != "" && host != base && effectiveBase(host) == base
}

func compactStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}
