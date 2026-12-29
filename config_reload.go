package botguard

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Every request holds one immutable version. Retired stores close only after
// requests using that version have finished; unchanged stores are shared.
type guardVersion struct {
	guard *Guard
	users sync.WaitGroup
}

type configReloader struct {
	runtimeHeaders HeaderConfig
	paramHeaders   HeaderConfig
	mu             sync.RWMutex
	current        *guardVersion
	source         configFileSource
	digest         [32]byte
	exists         bool
	lastError      string
	stop           chan struct{}
	done           chan struct{}
	retired        sync.WaitGroup
}

func newReloadingGuard(initial *Guard, source *configFileSource) *Guard {
	r := &configReloader{runtimeHeaders: initial.cfg.Headers, paramHeaders: initial.cfg.paramHeaders, current: &guardVersion{guard: initial}, source: *source,
		digest: source.digest, exists: source.exists, stop: make(chan struct{}), done: make(chan struct{})}
	root := &Guard{cfg: initial.cfg, reloader: r}
	go r.run(initial.cfg.ConfigReloadInterval)
	return root
}

func noRelease() {}

func (g *Guard) acquire() (*Guard, func()) {
	if g.reloader == nil {
		return g, noRelease
	}
	r := g.reloader
	r.mu.RLock()
	version := r.current
	if version != nil {
		version.users.Add(1)
	}
	r.mu.RUnlock()
	if version == nil {
		return nil, noRelease
	}
	return version.guard, version.users.Done
}

func (r *configReloader) run(interval time.Duration) {
	defer close(r.done)
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-timer.C:
			interval = r.check()
			if interval <= 0 {
				return
			}
			timer.Reset(interval)
		}
	}
}

func (r *configReloader) check() time.Duration {
	// Only the watcher writes versions; Close first waits for this loop.
	r.mu.RLock()
	previous := r.current.guard
	r.mu.RUnlock()
	interval := previous.cfg.ConfigReloadInterval
	data, exists, err := readParamsFile(r.source.path)
	if err != nil {
		r.report(previous, err)
		return interval
	}
	if !exists {
		if r.exists {
			r.report(previous, errors.New("configuration file disappeared; keeping the last working configuration"))
		}
		return interval
	}
	digest := sha256.Sum256(data)
	if r.exists && digest == r.digest {
		return interval
	}
	// Remember invalid contents too: unchanged broken files are not reparsed
	// or logged on every poll. A subsequent edit is always tried again.
	r.digest, r.exists = digest, true
	p, err := decodeParamsFile(r.source.path, data, cloneParams(r.source.base))
	if err != nil {
		r.report(previous, err)
		return interval
	}
	p.configFile = &r.source
	cfg := NewConfig(p)
	cfg = preserveRuntimeConfig(cfg, previous.cfg)
	cfg.Headers = preserveHeaderOverrides(cfg.Headers, r.runtimeHeaders, r.paramHeaders)
	next, err := newGuard(previous.store.rdb, cfg, previous)
	if err != nil {
		r.report(previous, err)
		return interval
	}
	if cfg.Store.Enabled && cfg.Store.DB != nil && next.fps == nil && previous.fps != nil {
		next.Close()
		r.report(previous, errors.New("new fingerprint store could not be initialized"))
		return interval
	}
	r.mu.Lock()
	old := r.current
	r.current = &guardVersion{guard: next}
	r.mu.Unlock()
	r.lastError = ""
	r.retire(old)
	next.log.Info("config_reloaded", "path", r.source.path, "interval", cfg.ConfigReloadInterval.String())
	return cfg.ConfigReloadInterval
}

// File settings are Params-based. Preserve lower-level runtime hooks and
// settings which JSON cannot express, rather than resetting them on a poll.
func preserveRuntimeConfig(next, previous Config) Config {
	next.KeyPrefix, next.now = previous.KeyPrefix, previous.now
	next.OnVerdict, next.OnError, next.OnChallengeResult = previous.OnVerdict, previous.OnError, previous.OnChallengeResult
	next.FailOpen = previous.FailOpen
	next.ClearanceMult, next.ClearanceBindSubnet = previous.ClearanceMult, previous.ClearanceBindSubnet
	thresholds := next.Thresholds
	next.Thresholds = previous.Thresholds
	next.Thresholds.ChallengeAt, next.Thresholds.CheckboxAt = thresholds.ChallengeAt, thresholds.CheckboxAt
	next.Thresholds.CaptchaAt, next.Thresholds.BlockAt = thresholds.CaptchaAt, thresholds.BlockAt
	next.Thresholds.HardReasons = thresholds.HardReasons
	challenge := next.Challenge
	next.Challenge = previous.Challenge
	next.Challenge.BaseDifficulty, next.Challenge.MaxDifficulty = challenge.BaseDifficulty, challenge.MaxDifficulty
	next.Challenge.TokenTTL, next.Challenge.ContactHTML = challenge.TokenTTL, challenge.ContactHTML
	trusted := next.Network.TrustedASN
	next.Network = previous.Network
	next.Network.TrustedASN = trusted
	behavior := next.Behavior.Enabled
	next.Behavior = previous.Behavior
	next.Behavior.Enabled = behavior
	next.Bots = previous.Bots
	store := next.Store
	next.Store = previous.Store
	next.Store.Enabled, next.Store.DB = store.Enabled, store.DB
	next.Store.Table, next.Store.Dialect, next.Store.SampleRate = store.Table, store.Dialect, store.SampleRate
	return next
}

func (r *configReloader) report(g *Guard, err error) {
	if r.lastError == err.Error() {
		return
	}
	r.lastError = err.Error()
	g.log.Error("config_reload_failed", "path", r.source.path, "error", err)
	if g.cfg.OnError != nil {
		g.cfg.OnError(fmt.Errorf("botguard: reload: %w", err))
	}
}

func (r *configReloader) retire(old *guardVersion) {
	r.retired.Add(1)
	go func() {
		defer r.retired.Done()
		old.users.Wait()
		old.guard.Close()
	}()
}

func (r *configReloader) close() {
	close(r.stop)
	<-r.done
	r.mu.Lock()
	current := r.current
	r.current = nil
	r.mu.Unlock()
	current.users.Wait()
	current.guard.Close()
	r.retired.Wait()
}

// Endpoint handlers resolve their guard at request time, including callbacks
// already registered with a framework before the file was changed.
func (g *Guard) serveCurrent(w http.ResponseWriter, r *http.Request, h func(*Guard, http.ResponseWriter, *http.Request)) {
	current, release := g.acquire()
	defer release()
	if current == nil {
		httpError(w, http.StatusServiceUnavailable, "botguard closed")
		return
	}
	if current.cfg.Mode == ModeOff {
		http.NotFound(w, r)
		return
	}
	h(current, w, r)
}
