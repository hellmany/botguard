package botguard

import (
	"database/sql"
	"net/http"
	"slices"
	"sync"
)

type statsConfig struct {
	logPath               string
	storeTable            string
	storeDB               *sql.DB
	maxBytes              int64
	checkboxAt, captchaAt float64
	hardReasons           []string
	logger                Logger
	user, password        string
}

var statsConfigMu sync.RWMutex

func statsFromParams(p Params) statsConfig {
	c := statsConfig{logPath: p.LogPath, storeTable: p.StoreDSN, storeDB: p.DB,
		maxBytes: 2 << 30, checkboxAt: p.CheckboxAt, captchaAt: p.CaptchaAt,
		hardReasons: slices.Clone(p.HardReasons), logger: p.Logger, user: p.StatsUser, password: p.StatsPassword}
	if p.StatsMaxBytes > 0 {
		c.maxBytes = p.StatsMaxBytes
	}
	return c
}

// Package-level helpers retain their legacy InitStats configuration. Guard
// routes use an immutable, guard-local copy, so reloads never race globals.
func globalStatsConfig() statsConfig {
	statsConfigMu.RLock()
	defer statsConfigMu.RUnlock()
	return statsConfig{logPath: bgLogPath, storeTable: bgStoreTable, storeDB: bgStoreDB,
		maxBytes: bgStatsMaxBytes, checkboxAt: bgCheckboxAt, captchaAt: bgCaptchaAt,
		hardReasons: bgHardReasons, logger: bgLogger, user: bgStatsUser, password: bgStatsPass}
}

func (g *Guard) statsSettings() statsConfig {
	if g.cfg.stats != nil {
		return *g.cfg.stats
	}
	return globalStatsConfig()
}

func (g *Guard) StatsHTTP(w http.ResponseWriter, r *http.Request) {
	g.serveCurrent(w, r, func(current *Guard, w http.ResponseWriter, r *http.Request) {
		current.statsSettings().serveHTTP(w, r)
	})
}

func (g *Guard) StatsResetHTTP(w http.ResponseWriter, r *http.Request) {
	g.serveCurrent(w, r, func(current *Guard, w http.ResponseWriter, r *http.Request) {
		current.statsSettings().resetHTTP(w, r)
	})
}
