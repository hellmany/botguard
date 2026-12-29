// File-based overrides for the Params configuration.
package botguard

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"time"
)

// LoadParamsFile loads optional JSON overrides. With no base it
// starts from DefaultParams(); with one base it preserves that complete Params
// value, including explicit false/zero values and runtime dependencies. Build
// such a base with DefaultParams() before applying the application's settings.
//
// Priority is file > base > defaults used to build the base. Missing fields
// preserve the base; limits merge by dimension, while lists replace it.
// An empty path or missing file returns the base unchanged. Other I/O errors,
// invalid JSON, nulls and unknown fields return an error, never a partial load.
// It remembers the original base and file for New: a positive
// ConfigReloadInterval starts change polling when the Guard is created.
func LoadParamsFile(path string, base ...Params) (Params, error) {
	if len(base) > 1 {
		return Params{}, errors.New("botguard: LoadParamsFile accepts at most one base")
	}
	p := DefaultParams()
	if len(base) == 1 {
		p = base[0]
	}
	if path == "" {
		return p, nil
	}
	baseParams := cloneParams(p)
	baseParams.configFile = nil
	data, exists, err := readParamsFile(path)
	if err != nil {
		return Params{}, err
	}
	if exists {
		p, err = decodeParamsFile(path, data, p)
		if err != nil {
			return Params{}, err
		}
	}
	p.configFile = &configFileSource{path: path, base: baseParams, exists: exists, digest: sha256.Sum256(data)}
	return p, nil
}

func readParamsFile(path string) ([]byte, bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("botguard: open configuration %q: %w", path, err)
	}
	defer f.Close()
	const maxSize = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, true, fmt.Errorf("botguard: read configuration %q: %w", path, err)
	}
	if len(data) > maxSize {
		return nil, true, fmt.Errorf("botguard: configuration %q exceeds 1 MiB", path)
	}
	return data, true, nil
}

func decodeParamsFile(path string, data []byte, p Params) (Params, error) {
	// A null setting must not silently behave like an omitted optional field.
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil {
		return Params{}, fmt.Errorf("botguard: decode configuration %q: %w", path, err)
	}
	if err := rejectConfigNull(raw, "$"); err != nil {
		return Params{}, fmt.Errorf("botguard: configuration %q: %w", path, err)
	}
	var file paramsFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return Params{}, fmt.Errorf("botguard: decode configuration %q: %w", path, err)
	}
	overlayParam(&p.Enforce, file.Enforce)
	if file.ConfigReloadInterval != nil {
		p.ConfigReloadInterval = time.Duration(*file.ConfigReloadInterval)
	}
	overlayParam(&p.Disabled, file.Disabled)
	overlayParam(&p.CloudflareHeader, file.CloudflareHeader)
	if file.Headers != nil {
		file.Headers.apply(&p.Headers)
		if file.Headers.Cloudflare != nil {
			p.CloudflareHeader = *file.Headers.Cloudflare
		}
	}
	overlayParam(&p.TrackingCookie, file.TrackingCookie)
	overlayParam(&p.SharedScoreDims, file.SharedScoreDims)
	overlayParam(&p.RefererMode, file.RefererMode)
	overlayParam(&p.RefererParam, file.RefererParam)
	overlayParam(&p.StatsMaxBytes, file.StatsMaxBytes)
	overlayParam(&p.LogAllowed, file.LogAllowed)
	overlayParam(&p.LogAllowedSampleRate, file.LogAllowedSampleRate)
	overlayParam(&p.LogPath, file.LogPath)
	overlayParam(&p.Secret, file.Secret)
	overlayParam(&p.StoreDSN, file.StoreDSN)
	overlayParam(&p.StoreDialect, file.StoreDialect)
	overlayParam(&p.ChallengeAt, file.ChallengeAt)
	overlayParam(&p.CheckboxAt, file.CheckboxAt)
	overlayParam(&p.HardReasons, file.HardReasons)
	overlayParam(&p.BlockAI, file.BlockAI)
	overlayParam(&p.CaptchaAt, file.CaptchaAt)
	overlayParam(&p.BlockAt, file.BlockAt)
	overlayParam(&p.RulesMode, file.RulesMode)
	overlayParam(&p.StatsUser, file.StatsUser)
	overlayParam(&p.StatsPassword, file.StatsPassword)
	overlayParam(&p.BaseDifficulty, file.BaseDifficulty)
	overlayParam(&p.MaxDifficulty, file.MaxDifficulty)
	overlayParam(&p.TrustedASN, file.TrustedASN)
	overlayParam(&p.TrustedIPs, file.TrustedIPs)
	overlayParam(&p.SkipPaths, file.SkipPaths)
	overlayParam(&p.ContactHTML, file.ContactHTML)
	overlayParam(&p.Behavior, file.Behavior)
	overlayParam(&p.SampleRate, file.SampleRate)
	if file.ClearanceTTL != nil {
		p.ClearanceTTL = time.Duration(*file.ClearanceTTL)
	}
	if file.TokenTTL != nil {
		p.TokenTTL = time.Duration(*file.TokenTTL)
	}
	if file.Window != nil {
		p.Window = time.Duration(*file.Window)
	}
	if file.Limits != nil {
		p.Limits = maps.Clone(p.Limits)
		if p.Limits == nil {
			p.Limits = make(map[string]float64)
		}
		for name, limit := range *file.Limits {
			p.Limits[name] = limit
		}
	}
	if file.Rules != nil {
		p.Rules = make([]Rule, len(*file.Rules))
		for i, rule := range *file.Rules {
			p.Rules[i] = Rule{Match: rule.Match, Name: rule.Name, Action: rule.Action,
				BotName: rule.BotName, ASNs: rule.ASNs, Comment: rule.Comment}
		}
	}
	if file.HTTP2Fingerprint != nil {
		h := file.HTTP2Fingerprint
		overlayParam(&p.HTTP2Fingerprint.Mode, h.Mode)
		if h.Profiles != nil {
			p.HTTP2Fingerprint.Profiles = make([]HTTP2BrowserProfile, len(*h.Profiles))
			for i, profile := range *h.Profiles {
				p.HTTP2Fingerprint.Profiles[i] = HTTP2BrowserProfile{Browser: profile.Browser,
					MinMajor: profile.MinMajor, MaxMajor: profile.MaxMajor, PseudoHeaderOrders: profile.PseudoHeaderOrders}
			}
		}
	}
	if err := file.validate(p); err != nil {
		return Params{}, fmt.Errorf("botguard: configuration %q: %w", path, err)
	}
	return p, nil
}

func overlayParam[T any](dst *T, src *T) {
	if src != nil {
		*dst = *src
	}
}

// Only settings belong in JSON. Redis, DB, Logger and callbacks stay supplied
// by the application and cannot be replaced with file data.
type paramsFile struct {
	Headers              *fileHeaders          `json:"headers"`
	ConfigReloadInterval *reloadInterval       `json:"config_reload_interval"`
	Enforce              *bool                 `json:"enforce"`
	Disabled             *bool                 `json:"disabled"`
	CloudflareHeader     *string               `json:"cloudflare_header"`
	TrackingCookie       *string               `json:"tracking_cookie"`
	SharedScoreDims      *[]string             `json:"shared_score_dims"`
	RefererMode          *string               `json:"referer_mode"`
	RefererParam         *string               `json:"referer_param"`
	StatsMaxBytes        *int64                `json:"stats_max_bytes"`
	LogAllowed           *bool                 `json:"log_allowed"`
	LogAllowedSampleRate *float64              `json:"log_allowed_sample_rate"`
	LogPath              *string               `json:"log_path"`
	Secret               *string               `json:"secret"`
	StoreDSN             *string               `json:"store_dsn"`
	StoreDialect         *string               `json:"store_dialect"`
	ChallengeAt          *float64              `json:"challenge_at"`
	CheckboxAt           *float64              `json:"checkbox_at"`
	HardReasons          *[]string             `json:"hard_reasons"`
	BlockAI              *bool                 `json:"block_ai"`
	CaptchaAt            *float64              `json:"captcha_at"`
	BlockAt              *float64              `json:"block_at"`
	RulesMode            *RulesMode            `json:"rules_mode"`
	StatsUser            *string               `json:"stats_user"`
	StatsPassword        *string               `json:"stats_password"`
	BaseDifficulty       *int                  `json:"base_difficulty"`
	MaxDifficulty        *int                  `json:"max_difficulty"`
	TrustedASN           *[]uint32             `json:"trusted_asn"`
	TrustedIPs           *[]string             `json:"trusted_ips"`
	SkipPaths            *[]string             `json:"skip_paths"`
	ContactHTML          *string               `json:"contact_html"`
	Behavior             *bool                 `json:"behavior"`
	SampleRate           *float64              `json:"sample_rate"`
	ClearanceTTL         *configDuration       `json:"clearance_ttl"`
	TokenTTL             *configDuration       `json:"token_ttl"`
	Window               *configDuration       `json:"window"`
	Limits               *map[string]float64   `json:"limits"`
	Rules                *[]fileRule           `json:"rules"`
	HTTP2Fingerprint     *fileHTTP2Fingerprint `json:"http2_fingerprint"`
}

type fileRule struct {
	Match   string     `json:"match"`
	Name    string     `json:"name"`
	Action  RuleAction `json:"action"`
	BotName string     `json:"bot_name"`
	ASNs    []uint32   `json:"asns"`
	Comment string     `json:"comment"`
}

type fileHTTP2Fingerprint struct {
	Mode     *HTTP2FingerprintMode `json:"mode"`
	Profiles *[]fileHTTP2Profile   `json:"profiles"`
}

type fileHTTP2Profile struct {
	Browser            string   `json:"browser"`
	MinMajor           int      `json:"min_major"`
	MaxMajor           int      `json:"max_major"`
	PseudoHeaderOrders []string `json:"pseudo_header_orders"`
}

type configDuration time.Duration

func (d *configDuration) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return errors.New("durations must be strings such as \"1m\" or \"1h\"")
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return errors.New("durations must be positive strings such as \"1m\" or \"1h\"")
	}
	*d = configDuration(parsed)
	return nil
}

func rejectConfigNull(v any, path string) error {
	switch value := v.(type) {
	case nil:
		return fmt.Errorf("%s must not be null; omit it to keep the current setting", path)
	case map[string]any:
		for key, child := range value {
			if err := rejectConfigNull(child, path+"."+key); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range value {
			if err := rejectConfigNull(child, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (f paramsFile) validate(p Params) error {
	if err := validateHeaders(headersFromParams(p)); err != nil {
		return err
	}
	if f.LogAllowedSampleRate != nil && (p.LogAllowedSampleRate < 0 || p.LogAllowedSampleRate > 1) {
		return errors.New("log_allowed_sample_rate must be between 0 and 1")
	}
	if f.ChallengeAt != nil || f.BlockAt != nil {
		if p.ChallengeAt <= 0 || p.BlockAt <= p.ChallengeAt {
			return errors.New("block_at must be greater than positive challenge_at")
		}
	}
	if (f.CheckboxAt != nil && p.CheckboxAt < 0) || (f.CaptchaAt != nil && p.CaptchaAt < 0) {
		return errors.New("checkbox_at and captcha_at must be nonnegative (0 disables them)")
	}
	if f.StatsMaxBytes != nil && p.StatsMaxBytes < 0 {
		return errors.New("stats_max_bytes must be nonnegative")
	}
	if f.SampleRate != nil && (p.SampleRate < 0 || p.SampleRate > 1) {
		return errors.New("sample_rate must be between 0 and 1")
	}
	if f.BaseDifficulty != nil || f.MaxDifficulty != nil {
		if p.BaseDifficulty < 1 || p.MaxDifficulty < p.BaseDifficulty || p.MaxDifficulty > 256 {
			return errors.New("difficulty must satisfy 1 <= base_difficulty <= max_difficulty <= 256")
		}
	}
	if f.RulesMode != nil {
		switch p.RulesMode {
		case "", RulesAppend, RulesOverride:
		default:
			return fmt.Errorf("unknown rules_mode %q", p.RulesMode)
		}
	}
	if f.RefererMode != nil {
		switch p.RefererMode {
		case "", "inject", "param", "both", "off":
		default:
			return fmt.Errorf("unknown referer_mode %q", p.RefererMode)
		}
	}
	if f.StoreDialect != nil {
		switch p.StoreDialect {
		case "", "mysql", "postgres", "sqlite":
		default:
			return fmt.Errorf("unknown store_dialect %q", p.StoreDialect)
		}
	}
	if f.HTTP2Fingerprint != nil {
		if err := p.HTTP2Fingerprint.validate(); err != nil {
			return err
		}
	}
	if f.Limits != nil {
		known := make(map[string]bool)
		for _, dim := range dimensionsB() {
			known[dim.Name] = true
		}
		for name, limit := range *f.Limits {
			if !known[name] || limit <= 0 {
				return fmt.Errorf("unknown or nonpositive rate limit %q", name)
			}
		}
	}
	if f.Rules != nil {
		for i, rule := range p.Rules {
			if rule.Match == "" && rule.Name == "" {
				return fmt.Errorf("rules[%d] needs match or name", i)
			}
			switch rule.Action {
			case "", RuleAllow, RuleBlock, RuleChallenge, RuleScore, RuleKnownBot:
			default:
				return fmt.Errorf("unknown action in rules[%d]", i)
			}
		}
	}
	return nil
}

// Metadata is installation-local and cannot be supplied by JSON.
type configFileSource struct {
	path   string
	base   Params
	exists bool
	digest [32]byte
}

type reloadInterval time.Duration

func (d *reloadInterval) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return errors.New("config_reload_interval must be a duration string")
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed < 0 {
		return errors.New("config_reload_interval must be nonnegative, e.g. \"5s\" or \"0s\"")
	}
	*d = reloadInterval(parsed)
	return nil
}

func cloneParams(p Params) Params {
	p.Limits = maps.Clone(p.Limits)
	p.SharedScoreDims = slices.Clone(p.SharedScoreDims)
	p.HardReasons = slices.Clone(p.HardReasons)
	p.TrustedASN = slices.Clone(p.TrustedASN)
	p.TrustedIPs = slices.Clone(p.TrustedIPs)
	p.SkipPaths = slices.Clone(p.SkipPaths)
	p.Rules = slices.Clone(p.Rules)
	for i := range p.Rules {
		p.Rules[i].ASNs = slices.Clone(p.Rules[i].ASNs)
	}
	p.HTTP2Fingerprint.Profiles = slices.Clone(p.HTTP2Fingerprint.Profiles)
	for i := range p.HTTP2Fingerprint.Profiles {
		p.HTTP2Fingerprint.Profiles[i].PseudoHeaderOrders = slices.Clone(p.HTTP2Fingerprint.Profiles[i].PseudoHeaderOrders)
	}
	return p
}
