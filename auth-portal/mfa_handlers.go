package main

import (
	"auth-portal/providers"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	errMFAMethodNotAllowed = "method not allowed"
	errMFASessionRequired  = "session required"
	errMFAUserNotFound     = "user not found"
	errMFALookupFailed     = "lookup failed"
	errMFAInvalidPayload   = "invalid payload"
	errMFACodeRequired     = "code required"
	errMFASessionSetup     = "session setup failed"
	errMFASecretInvalid    = "secret invalid"
)

type mfaStartResponse struct {
	OK                bool   `json:"ok"`
	Secret            string `json:"secret"`
	Otpauth           string `json:"otpauth"`
	QRCodePNG         []byte `json:"qrCodePng,omitempty"`
	Issuer            string `json:"issuer"`
	Account           string `json:"account"`
	Digits            int    `json:"digits"`
	Period            int    `json:"period"`
	Drift             int    `json:"drift"`
	Enforced          bool   `json:"enforced"`
	PreviouslyEnabled bool   `json:"previouslyEnabled"`
}

type mfaVerifyRequest struct {
	Code string `json:"code"`
}

type mfaVerifyResponse struct {
	OK            bool     `json:"ok"`
	RecoveryCodes []string `json:"recoveryCodes"`
}

type mfaChallengeVerifyRequest struct {
	Code string `json:"code"`
	Next string `json:"next,omitempty"`
}

type mfaChallengeVerifyResponse struct {
	OK                     bool   `json:"ok"`
	Redirect               string `json:"redirect"`
	RecoveryUsed           bool   `json:"recoveryUsed"`
	RemainingRecoveryCodes int    `json:"remainingRecoveryCodes"`
}

type mfaVerificationContext struct {
	sealed string
	secret string
	digits int
	period int
	skew   int
}

func mfaEnrollmentStartHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		mfaError(w, http.StatusMethodNotAllowed, errMFAMethodNotAllowed)
		return
	}

	if !mfaEnrollmentEnabled {
		mfaError(w, http.StatusNotFound, "MFA enrollment disabled")
		return
	}

	uuid := uuidFrom(r.Context())
	if uuid == "" {
		mfaError(w, http.StatusUnauthorized, errMFASessionRequired)
		return
	}

	user, err := getUserByUUIDPreferred(uuid)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			mfaError(w, http.StatusUnauthorized, errMFAUserNotFound)
			return
		}
		log.Printf("mfa enroll: user lookup failed: %v", err)
		mfaError(w, http.StatusInternalServerError, errMFALookupFailed)
		return
	}

	secret, err := generateTOTPSecret()
	if err != nil {
		log.Printf("mfa enroll: secret generation failed: %v", err)
		mfaError(w, http.StatusInternalServerError, "secret generation failed")
		return
	}

	sealed, err := SealToken(secret)
	if err != nil {
		log.Printf("mfa enroll: sealing secret failed: %v", err)
		mfaError(w, http.StatusInternalServerError, "secret storage failed")
		return
	}

	digits, period, drift := defaultMFAMetadata()

	previouslyEnabled := false
	if rec, err := getMFARecord(user.ID); err == nil {
		previouslyEnabled = rec.IsVerified
	} else if !errors.Is(err, sql.ErrNoRows) {
		log.Printf("mfa enroll: load existing record failed: %v", err)
	}

	if err := beginMFAEnrollment(user.ID, sealed, "totp-sha1", digits, period, drift); err != nil {
		log.Printf("mfa enroll: begin failed: %v", err)
		mfaError(w, http.StatusInternalServerError, "enrollment setup failed")
		return
	}

	account := strings.TrimSpace(usernameFrom(r.Context()))
	if account == "" && user.Email.Valid {
		account = strings.TrimSpace(user.Email.String)
	}
	if account == "" {
		account = uuid
	}

	label := url.PathEscape(fmt.Sprintf("%s:%s", mfaIssuer, account))
	issuerParam := url.QueryEscape(mfaIssuer)
	otpauth := fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&period=%d&digits=%d", label, secret, issuerParam, period, digits)

	respondJSON(w, http.StatusOK, mfaStartResponse{
		OK:                true,
		Secret:            secret,
		Otpauth:           otpauth,
		QRCodePNG:         enrollmentQRPNG(otpauth),
		Issuer:            mfaIssuer,
		Account:           account,
		Digits:            digits,
		Period:            period,
		Drift:             drift,
		Enforced:          mfaEnforceForAllUsers,
		PreviouslyEnabled: previouslyEnabled,
	})
}

func mfaEnrollmentVerifyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		mfaError(w, http.StatusMethodNotAllowed, errMFAMethodNotAllowed)
		return
	}

	uuid := uuidFrom(r.Context())
	if uuid == "" {
		mfaError(w, http.StatusUnauthorized, errMFASessionRequired)
		return
	}

	code, ok := decodeMFAVerifyCode(w, r)
	if !ok {
		return
	}

	user, ok := lookupMFAUserByUUID(w, uuid, "mfa verify")
	if !ok {
		return
	}

	verifyCtx, ok := loadMFAEnrollmentVerificationContext(w, user.ID)
	if !ok {
		return
	}

	counter, matched := validateTOTP(code, verifyCtx.secret, time.Now(), verifyCtx.period, verifyCtx.skew, verifyCtx.digits)
	if !matched {
		mfaError(w, http.StatusUnauthorized, "invalid code")
		return
	}

	recoveryCodes, err := generateDefaultRecoveryCodes()
	if err != nil {
		log.Printf("mfa verify: recovery code generation failed: %v", err)
		mfaError(w, http.StatusInternalServerError, "recovery generation failed")
		return
	}
	if err := markMFASecretVerified(user.ID, verifyCtx.sealed, counter, recoveryCodes); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			mfaError(w, http.StatusConflict, "enrollment missing")
			return
		}
		log.Printf("mfa verify: mark verified failed: %v", err)
		mfaError(w, http.StatusInternalServerError, "verification save failed")
		return
	}

	username := resolveMFASessionUsername(r, user, uuid)
	if err := setSessionCookie(w, uuid, username); err != nil {
		log.Printf("mfa verify: set session failed for %s (%s): %v", username, uuid, err)
		mfaError(w, http.StatusInternalServerError, errMFASessionSetup)
		return
	}

	respondJSON(w, http.StatusOK, mfaVerifyResponse{OK: true, RecoveryCodes: recoveryCodes})
}

func mfaChallengeVerifyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		mfaError(w, http.StatusMethodNotAllowed, errMFAMethodNotAllowed)
		return
	}

	claims, err := pendingClaimsFromRequest(r)
	if err != nil {
		mfaError(w, http.StatusUnauthorized, "challenge expired")
		return
	}

	req, rawCode, ok := decodeMFAChallengeRequest(w, r)
	if !ok {
		return
	}

	user, ok := lookupMFAUserByUUID(w, claims.UUID, "mfa challenge")
	if !ok {
		return
	}

	verifyCtx, ok := loadMFAChallengeVerificationContext(w, user.ID, claims)
	if !ok {
		return
	}

	validated, recoveryUsed, ok := validateMFAChallengeCode(w, user.ID, rawCode, verifyCtx, claims)
	if !ok {
		return
	}
	if !validated {
		mfaError(w, http.StatusUnauthorized, "Unable to verify this code. Wait for a new authenticator code or use an unused recovery code.")
		return
	}

	if recoveryUsed {
		if err := touchMFALastUsed(user.ID); err != nil {
			log.Printf("mfa challenge: touch last used failed for %s (%s): %v", claims.Username, claims.UUID, err)
		}
	}

	if err := setSessionCookie(w, claims.UUID, claims.Username); err != nil {
		log.Printf("mfa challenge: set session failed for %s (%s): %v", claims.Username, claims.UUID, err)
		mfaError(w, http.StatusInternalServerError, errMFASessionSetup)
		return
	}

	remaining := remainingRecoveryCodeCount(user.ID, claims)

	respondJSON(w, http.StatusOK, mfaChallengeVerifyResponse{
		OK:                     true,
		Redirect:               sanitizeOIDCContinueTarget(req.Next),
		RecoveryUsed:           recoveryUsed,
		RemainingRecoveryCodes: remaining,
	})
}

func decodeMFAVerifyCode(w http.ResponseWriter, r *http.Request) (string, bool) {
	var req mfaVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		mfaError(w, http.StatusBadRequest, errMFAInvalidPayload)
		return "", false
	}
	code := normalizeMFACode(req.Code)
	if code == "" {
		mfaError(w, http.StatusBadRequest, errMFACodeRequired)
		return "", false
	}
	return code, true
}

func lookupMFAUserByUUID(w http.ResponseWriter, uuid, logPrefix string) (User, bool) {
	user, err := getUserByUUIDPreferred(uuid)
	if err == nil {
		return user, true
	}
	if errors.Is(err, sql.ErrNoRows) {
		mfaError(w, http.StatusUnauthorized, errMFAUserNotFound)
		return User{}, false
	}
	log.Printf("%s: user lookup failed for %s: %v", logPrefix, uuid, err)
	mfaError(w, http.StatusInternalServerError, errMFALookupFailed)
	return User{}, false
}

func loadMFAEnrollmentVerificationContext(w http.ResponseWriter, userID int) (mfaVerificationContext, bool) {
	rec, err := getMFARecord(userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			mfaError(w, http.StatusConflict, "enrollment not started")
			return mfaVerificationContext{}, false
		}
		log.Printf("mfa verify: load record failed: %v", err)
		mfaError(w, http.StatusInternalServerError, errMFALookupFailed)
		return mfaVerificationContext{}, false
	}
	if !rec.SecretEnc.Valid || strings.TrimSpace(rec.SecretEnc.String) == "" {
		mfaError(w, http.StatusConflict, "secret unavailable")
		return mfaVerificationContext{}, false
	}

	secret, err := OpenToken(rec.SecretEnc.String)
	if err != nil {
		log.Printf("mfa verify: open secret failed: %v", err)
		mfaError(w, http.StatusInternalServerError, errMFASecretInvalid)
		return mfaVerificationContext{}, false
	}

	digits, period, skew := mfaTimingFromRecord(rec)
	return mfaVerificationContext{sealed: rec.SecretEnc.String, secret: secret, digits: digits, period: period, skew: skew}, true
}

func mfaTimingFromRecord(rec MFARecord) (int, int, int) {
	digits := rec.Digits
	if digits <= 0 {
		digits = defaultMFADigits
	}
	period := rec.PeriodSeconds
	if period <= 0 {
		period = defaultMFAPeriodSeconds
	}
	skew := rec.DriftSteps
	if skew < 0 {
		skew = 0
	}
	return digits, period, skew
}

func resolveMFASessionUsername(r *http.Request, user User, fallbackUUID string) string {
	username := strings.TrimSpace(usernameFrom(r.Context()))
	if username == "" {
		username = strings.TrimSpace(user.Username)
	}
	if username == "" {
		username = fallbackUUID
	}
	return username
}

func decodeMFAChallengeRequest(w http.ResponseWriter, r *http.Request) (mfaChallengeVerifyRequest, string, bool) {
	var req mfaChallengeVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		mfaError(w, http.StatusBadRequest, errMFAInvalidPayload)
		return mfaChallengeVerifyRequest{}, "", false
	}
	rawCode := strings.TrimSpace(req.Code)
	if rawCode == "" {
		mfaError(w, http.StatusBadRequest, errMFACodeRequired)
		return mfaChallengeVerifyRequest{}, "", false
	}
	return req, rawCode, true
}

func loadMFAChallengeVerificationContext(w http.ResponseWriter, userID int, claims pendingMFAClaims) (mfaVerificationContext, bool) {
	rec, err := getMFARecord(userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			mfaError(w, http.StatusConflict, "mfa not enrolled")
			return mfaVerificationContext{}, false
		}
		log.Printf("mfa challenge: load record failed for %s (%s): %v", claims.Username, claims.UUID, err)
		mfaError(w, http.StatusInternalServerError, errMFALookupFailed)
		return mfaVerificationContext{}, false
	}
	if !rec.IsVerified {
		mfaError(w, http.StatusConflict, "mfa enrollment incomplete")
		return mfaVerificationContext{}, false
	}

	digits, period, skew := mfaTimingFromRecord(rec)
	secret := ""
	if rec.SecretEnc.Valid {
		secret, err = OpenToken(rec.SecretEnc.String)
		if err != nil {
			log.Printf("mfa challenge: open secret failed for %s (%s): %v", claims.Username, claims.UUID, err)
			mfaError(w, http.StatusInternalServerError, errMFASecretInvalid)
			return mfaVerificationContext{}, false
		}
	}

	return mfaVerificationContext{
		sealed: rec.SecretEnc.String,
		secret: secret,
		digits: digits,
		period: period,
		skew:   skew,
	}, true
}

func validateMFAChallengeCode(
	w http.ResponseWriter,
	userID int,
	rawCode string,
	verifyCtx mfaVerificationContext,
	claims pendingMFAClaims,
) (bool, bool, bool) {
	normalized := normalizeMFACode(rawCode)
	if verifyCtx.secret != "" && normalized != "" {
		counter, matched := validateTOTP(normalized, verifyCtx.secret, time.Now(), verifyCtx.period, verifyCtx.skew, verifyCtx.digits)
		if matched {
			consumed, err := consumeMFACounter(userID, verifyCtx.sealed, counter)
			if err != nil {
				log.Print("mfa challenge: could not persist authenticator use")
				mfaError(w, http.StatusInternalServerError, "verification save failed")
				return false, false, false
			}
			return consumed, false, true
		}
	}
	hashed := hashRecoveryCode(rawCode)
	consumed, err := consumeMFARecoveryCode(userID, hashed)
	if err != nil {
		log.Printf("mfa challenge: consume recovery failed for %s (%s): %v", claims.Username, claims.UUID, err)
		mfaError(w, http.StatusInternalServerError, "recovery validation failed")
		return false, false, false
	}
	return consumed, consumed, true
}

func remainingRecoveryCodeCount(userID int, claims pendingMFAClaims) int {
	if count, err := countUnusedMFARecoveryCodes(userID); err == nil {
		return count
	} else {
		log.Printf("mfa challenge: count recovery codes failed for %s (%s): %v", claims.Username, claims.UUID, err)
	}
	return 0
}

func normalizeMFACode(code string) string {
	cleaned := strings.TrimSpace(code)
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, "_", "")
	return cleaned
}

func sanitizeOIDCContinueTarget(raw string) string {
	next := strings.TrimSpace(raw)
	if next == "" {
		return providers.PostAuthRedirectHome
	}
	next = strings.ReplaceAll(next, "\\", "/")
	if !strings.HasPrefix(next, "/oidc/authorize") {
		return providers.PostAuthRedirectHome
	}
	parsed, err := url.Parse(next)
	if err != nil || parsed.String() == "" || parsed.IsAbs() || parsed.Fragment != "" {
		return providers.PostAuthRedirectHome
	}
	if !(strings.HasPrefix(next, "/") && (len(next) == 1 || (next[1] != '/' && next[1] != '\\'))) {
		return providers.PostAuthRedirectHome
	}
	return parsed.Path + func() string {
		if parsed.RawQuery == "" {
			return ""
		}
		return "?" + parsed.RawQuery
	}()
}

func respondJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if payload != nil {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(payload)
	}
}
func mfaEnrollmentStatusHandler(w http.ResponseWriter, r *http.Request) {
	uuid := uuidFrom(r.Context())
	if uuid == "" {
		mfaError(w, http.StatusUnauthorized, errMFASessionRequired)
		return
	}

	user, err := getUserByUUIDPreferred(uuid)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, sql.ErrNoRows) {
			status = http.StatusUnauthorized
		}
		log.Printf("mfa status: user lookup failed for %s: %v", uuid, err)
		mfaError(w, status, "user lookup failed")
		return
	}

	var (
		enabled       bool
		pending       bool
		issuedAt      string
		verifiedAt    string
		lastUsedAt    string
		recoveryCount int
	)

	if rec, err := getMFARecord(user.ID); err == nil {
		enabled = rec.IsVerified
		pending = rec.SecretEnc.Valid && strings.TrimSpace(rec.SecretEnc.String) != "" && !rec.IsVerified
		issuedAt = rec.IssuedAt.UTC().Format(time.RFC3339)
		if rec.VerifiedAt.Valid {
			verifiedAt = rec.VerifiedAt.Time.UTC().Format(time.RFC3339)
		}
		if rec.LastUsedAt.Valid {
			lastUsedAt = rec.LastUsedAt.Time.UTC().Format(time.RFC3339)
		}
		if count, err := countUnusedMFARecoveryCodes(user.ID); err == nil {
			recoveryCount = count
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		log.Printf("mfa status: load record failed for %s (%s): %v", user.Username, uuid, err)
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"username":      user.Username,
		"enforced":      mfaEnforceForAllUsers,
		"enabled":       enabled,
		"pending":       pending,
		"issuedAt":      issuedAt,
		"verifiedAt":    verifiedAt,
		"lastUsedAt":    lastUsedAt,
		"recoveryCount": recoveryCount,
	})
}

func mfaError(w http.ResponseWriter, status int, message string) {
	respondJSON(w, status, map[string]any{"ok": false, "error": message})
}
