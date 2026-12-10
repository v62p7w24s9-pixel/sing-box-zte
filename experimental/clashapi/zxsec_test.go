// SPDX-License-Identifier: MIT
package clashapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	_ "github.com/sagernet/sing-box/common/zxsec"

	"github.com/go-chi/chi/v5"

	"zte/zx279133sec"
)

func TestClashAPIZXSecEndpoints(t *testing.T) {
	r := chi.NewRouter()
	r.Group(func(ar chi.Router) {
		ar.Use(authentication("prism-zxsec-token"))
		ar.Get("/zxsec", getZXSecTelemetry)
		ar.Post("/zxsec/reset", resetZXSecTelemetry)
	})

	// 1. Unauthorized without Bearer token
	reqUnauth := httptest.NewRequest(http.MethodGet, "/zxsec", nil)
	recUnauth := httptest.NewRecorder()
	r.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recUnauth.Code)
	}

	// 2. Authenticated GET /zxsec matches Mihomo schema + memory section
	reqGet := httptest.NewRequest(http.MethodGet, "/zxsec", nil)
	reqGet.Header.Set("Authorization", "Bearer prism-zxsec-token")
	recGet := httptest.NewRecorder()
	r.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /zxsec, got %d: %s", recGet.Code, recGet.Body.String())
	}

	var payload map[string]any
	if err := json.Unmarshal(recGet.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal /zxsec JSON: %v", err)
	}
	for _, requiredKey := range []string{
		"enabled",
		"disabled_by_env",
		"aes_priority_preferred",
		"ktls_available",
		"sessions",
		"tls",
		"direct_offload",
		"dataplane",
		"memory",
	} {
		if _, ok := payload[requiredKey]; !ok {
			t.Fatalf("missing top-level key %q in /zxsec response: %v", requiredKey, payload)
		}
	}
	directSection, ok := payload["direct_offload"].(map[string]any)
	if !ok {
		t.Fatalf("expected /zxsec direct_offload section to be an object, got %T", payload["direct_offload"])
	}
	for _, dKey := range []string{"supported", "active_lru_entries", "elements_synced"} {
		if _, ok := directSection[dKey]; !ok {
			t.Fatalf("missing direct_offload.%s in /zxsec response: %v", dKey, directSection)
		}
	}
	tlsSection, ok := payload["tls"].(map[string]any)
	if !ok {
		t.Fatalf("expected /zxsec tls section to be an object, got %T", payload["tls"])
	}
	for _, ktlsKey := range []string{
		"ktls_tx_upgraded",
		"ktls_rx_upgraded",
		"ktls_fallback_pd1",
	} {
		if _, ok := tlsSection[ktlsKey]; !ok {
			t.Fatalf("missing tls.%s in /zxsec response: %v", ktlsKey, tlsSection)
		}
	}

	// 3. Authenticated POST /zxsec/reset triggers ResetTelemetryHook
	var resetCalls atomic.Int32
	origReset := zx279133sec.ResetTelemetryHook
	zx279133sec.ResetTelemetryHook = func() {
		resetCalls.Add(1)
		if origReset != nil {
			origReset()
		}
	}
	t.Cleanup(func() {
		zx279133sec.ResetTelemetryHook = origReset
	})

	reqReset := httptest.NewRequest(http.MethodPost, "/zxsec/reset", nil)
	reqReset.Header.Set("Authorization", "Bearer prism-zxsec-token")
	recReset := httptest.NewRecorder()
	r.ServeHTTP(recReset, reqReset)
	if recReset.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST /zxsec/reset, got %d", recReset.Code)
	}
	if resetCalls.Load() != 1 {
		t.Fatalf("expected ResetTelemetryHook called once, got %d", resetCalls.Load())
	}
}
