package main

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestEnrollmentQR(t *testing.T) {
	const fixture = "otpauth://totp/Portal:fixture?secret=JBSWY3DPEHPK3PXP&issuer=Portal&period=30&digits=6"
	img, err := png.Decode(bytes.NewReader(enrollmentQRPNG(fixture)))
	if err != nil {
		t.Fatal(err)
	}
	if img.Bounds().Dx() != img.Bounds().Dy() || img.Bounds().Dx() < 220 {
		t.Fatal("expected a square QR image at least as wide as the display")
	}
	if data := enrollmentQRPNG(strings.Repeat("x", 4096)); len(data) != 0 {
		t.Fatal("oversized payload must fall back to manual entry")
	}
}

func TestEnrollmentAssets(t *testing.T) {
	w := httptest.NewRecorder()
	withSecurityHeaders(http.HandlerFunc(mfaEnrollPage)).ServeHTTP(w, httptest.NewRequest("GET", "/mfa/enroll", nil))
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the enrollment page must not be cached")
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "img-src 'self' data:") || strings.Contains(csp, "qrserver.com") {
		t.Fatal("unexpected image policy")
	}
	script, err := os.ReadFile("static/mfa_enroll.js")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(script, []byte("data:image/png;base64,")) || bytes.Contains(script, []byte("https://")) {
		t.Fatal("expected inline QR rendering without an external URL")
	}
}

// Run against the disposable database after the replay checks.
func checkLocalEnrollment(t *testing.T) {
	t.Helper()
	previous := mfaEnrollmentEnabled
	mfaEnrollmentEnabled = true
	defer func() { mfaEnrollmentEnabled = previous }()
	req := httptest.NewRequest("POST", "/mfa/enroll/start", nil)
	ctx := withUsername(withUUID(req.Context(), "fixture-id"), "fixture")
	w := httptest.NewRecorder()
	mfaEnrollmentStartHandler(w, req.WithContext(ctx))
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected enrollment response, status %d", w.Code)
	}
	var data mfaStartResponse
	if json.Unmarshal(w.Body.Bytes(), &data) != nil || !data.OK || data.Secret == "" {
		t.Fatal("missing manual entry details")
	}
	uri, err := url.Parse(data.Otpauth)
	if err != nil || uri.Scheme != "otpauth" || uri.Query().Get("secret") != data.Secret {
		t.Fatal("invalid authenticator link")
	}
	if len(data.QRCodePNG) == 0 || !bytes.Equal(data.QRCodePNG, enrollmentQRPNG(data.Otpauth)) {
		t.Fatal("expected the enrollment PNG to represent this authenticator URI")
	}
}
