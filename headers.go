package botguard

import "fmt"

// headersFromParams preserves the legacy CloudflareHeader alias. The nested
// Headers.Cloudflare setting wins when it is customized.
func headersFromParams(p Params) HeaderConfig {
	h := p.Headers
	if h.Cloudflare == "CF-Ray" {
		h.Cloudflare = p.CloudflareHeader
	}
	return h
}

type fileHeaders struct {
	IP                      *string `json:"ip"`
	ForwardedFor            *string `json:"forwarded_for"`
	TrustedProxyCount       *int    `json:"trusted_proxy_count"`
	JA4                     *string `json:"ja4"`
	ASN                     *string `json:"asn"`
	ASNOrg                  *string `json:"asn_org"`
	UsageType               *string `json:"usage_type"`
	ConnectionType          *string `json:"connection_type"`
	Country                 *string `json:"country"`
	HTTP2Fingerprint        *string `json:"http2_fingerprint"`
	Cloudflare              *string `json:"cloudflare"`
	UserAgent               *string `json:"user_agent"`
	Referer                 *string `json:"referer"`
	ForwardedProto          *string `json:"forwarded_proto"`
	CountryFallback         *string `json:"country_fallback"`
	Accept                  *string `json:"accept"`
	AcceptLanguage          *string `json:"accept_language"`
	AcceptEncoding          *string `json:"accept_encoding"`
	SecCHUA                 *string `json:"sec_ch_ua"`
	SecFetchMode            *string `json:"sec_fetch_mode"`
	SecFetchSite            *string `json:"sec_fetch_site"`
	UpgradeInsecureRequests *string `json:"upgrade_insecure_requests"`
}

func (f fileHeaders) apply(h *HeaderConfig) {
	overlayParam(&h.IP, f.IP)
	overlayParam(&h.ForwardedFor, f.ForwardedFor)
	overlayParam(&h.TrustedProxyCount, f.TrustedProxyCount)
	overlayParam(&h.JA4, f.JA4)
	overlayParam(&h.ASN, f.ASN)
	overlayParam(&h.ASNOrg, f.ASNOrg)
	overlayParam(&h.UsageType, f.UsageType)
	overlayParam(&h.ConnectionType, f.ConnectionType)
	overlayParam(&h.Country, f.Country)
	overlayParam(&h.HTTP2Fingerprint, f.HTTP2Fingerprint)
	overlayParam(&h.Cloudflare, f.Cloudflare)
	overlayParam(&h.UserAgent, f.UserAgent)
	overlayParam(&h.Referer, f.Referer)
	overlayParam(&h.ForwardedProto, f.ForwardedProto)
	overlayParam(&h.CountryFallback, f.CountryFallback)
	overlayParam(&h.Accept, f.Accept)
	overlayParam(&h.AcceptLanguage, f.AcceptLanguage)
	overlayParam(&h.AcceptEncoding, f.AcceptEncoding)
	overlayParam(&h.SecCHUA, f.SecCHUA)
	overlayParam(&h.SecFetchMode, f.SecFetchMode)
	overlayParam(&h.SecFetchSite, f.SecFetchSite)
	overlayParam(&h.UpgradeInsecureRequests, f.UpgradeInsecureRequests)
}

// Go Config overrides made after NewConfig remain authoritative across reloads.
func preserveHeaderOverrides(next, runtime, params HeaderConfig) HeaderConfig {
	if runtime.IP != params.IP {
		next.IP = runtime.IP
	}
	if runtime.ForwardedFor != params.ForwardedFor {
		next.ForwardedFor = runtime.ForwardedFor
	}
	if runtime.TrustedProxyCount != params.TrustedProxyCount {
		next.TrustedProxyCount = runtime.TrustedProxyCount
	}
	if runtime.JA4 != params.JA4 {
		next.JA4 = runtime.JA4
	}
	if runtime.ASN != params.ASN {
		next.ASN = runtime.ASN
	}
	if runtime.ASNOrg != params.ASNOrg {
		next.ASNOrg = runtime.ASNOrg
	}
	if runtime.UsageType != params.UsageType {
		next.UsageType = runtime.UsageType
	}
	if runtime.ConnectionType != params.ConnectionType {
		next.ConnectionType = runtime.ConnectionType
	}
	if runtime.Country != params.Country {
		next.Country = runtime.Country
	}
	if runtime.HTTP2Fingerprint != params.HTTP2Fingerprint {
		next.HTTP2Fingerprint = runtime.HTTP2Fingerprint
	}
	if runtime.Cloudflare != params.Cloudflare {
		next.Cloudflare = runtime.Cloudflare
	}
	if runtime.UserAgent != params.UserAgent {
		next.UserAgent = runtime.UserAgent
	}
	if runtime.Referer != params.Referer {
		next.Referer = runtime.Referer
	}
	if runtime.ForwardedProto != params.ForwardedProto {
		next.ForwardedProto = runtime.ForwardedProto
	}
	if runtime.CountryFallback != params.CountryFallback {
		next.CountryFallback = runtime.CountryFallback
	}
	if runtime.Accept != params.Accept {
		next.Accept = runtime.Accept
	}
	if runtime.AcceptLanguage != params.AcceptLanguage {
		next.AcceptLanguage = runtime.AcceptLanguage
	}
	if runtime.AcceptEncoding != params.AcceptEncoding {
		next.AcceptEncoding = runtime.AcceptEncoding
	}
	if runtime.SecCHUA != params.SecCHUA {
		next.SecCHUA = runtime.SecCHUA
	}
	if runtime.SecFetchMode != params.SecFetchMode {
		next.SecFetchMode = runtime.SecFetchMode
	}
	if runtime.SecFetchSite != params.SecFetchSite {
		next.SecFetchSite = runtime.SecFetchSite
	}
	if runtime.UpgradeInsecureRequests != params.UpgradeInsecureRequests {
		next.UpgradeInsecureRequests = runtime.UpgradeInsecureRequests
	}
	return next
}

func validateHeaders(h HeaderConfig) error {
	if h.TrustedProxyCount < 0 {
		return fmt.Errorf("headers.trusted_proxy_count must be nonnegative")
	}
	for _, name := range []string{h.IP, h.ForwardedFor, h.JA4, h.ASN, h.ASNOrg, h.UsageType, h.ConnectionType, h.Country, h.HTTP2Fingerprint, h.Cloudflare, h.UserAgent, h.Referer, h.ForwardedProto, h.CountryFallback, h.Accept, h.AcceptLanguage, h.AcceptEncoding, h.SecCHUA, h.SecFetchMode, h.SecFetchSite, h.UpgradeInsecureRequests} {
		for i := 0; i < len(name); i++ {
			c := name[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || containsHeaderToken(c)) {
				return fmt.Errorf("invalid header name %q", name)
			}
		}
	}
	return nil
}

func containsHeaderToken(c byte) bool {
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}
