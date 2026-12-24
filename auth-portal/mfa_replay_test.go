package main

import (
	"database/sql"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestTOTPMatchedStep(t *testing.T) {
	key := []byte("12345678901234567890")
	secret := base32NoPadding.EncodeToString(key)
	now := time.Unix(3000, 0)
	for step := int64(98); step <= 102; step++ {
		got, ok := validateTOTP(hotpValue(key, step, 6), secret, now, 30, 1, 6)
		if ok != (step >= 99 && step <= 101) || (ok && got != step) {
			t.Fatalf("step %d returned %d, %v", step, got, ok)
		}
	}
}

// Only run schema tests in a new disposable container. Never use DATABASE_URL.
func TestMFAReplayPostgres(t *testing.T) {
	dsn := startReplayDatabase(t)
	prev := db
	defer func() { db = prev }()
	connectReplayDatabase(t, dsn)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	run := func(query string) { t.Helper(); _, err := db.Exec(query); must(err) }
	must(createSchema())
	// Recreate the previous table shape with a verified enrollment.
	run("ALTER TABLE user_mfa DROP COLUMN last_used_counter")
	run("INSERT INTO users(id, username, media_uuid, mfa_enabled) VALUES(1,'fixture','fixture-id',true)")
	run("INSERT INTO user_mfa(user_id,secret_enc,is_verified) VALUES(1,'original',true)")
	must(createSchema())
	claim := func(secret string, step int64, want bool) {
		t.Helper()
		got, err := consumeMFACounter(1, secret, step)
		must(err)
		if got != want {
			t.Fatalf("step %d accepted=%v, want %v", step, got, want)
		}
	}
	claim("original", 100, true)
	must(db.Close())
	connectReplayDatabase(t, dsn)
	must(createSchema())
	claim("original", 100, false)
	claim("original", 99, false)
	checkConcurrentConsumption(t)
	must(beginMFAEnrollment(1, "replacement", "totp-sha1", 6, 30, 1))
	codes := []string{"fixture-recovery"}
	if err := markMFASecretVerified(1, "original", 102, codes); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("stale enrollment: %v", err)
	}
	run("ALTER TABLE user_mfa_recovery_codes ADD CONSTRAINT reject_insert CHECK (false)")
	if markMFASecretVerified(1, "replacement", 50, codes) == nil {
		t.Fatal("expected rollback")
	}
	run("ALTER TABLE user_mfa_recovery_codes DROP CONSTRAINT reject_insert")
	must(markMFASecretVerified(1, "replacement", 50, codes))
	claim("original", 102, false)
	claim("replacement", 50, false)
	claim("replacement", 51, true)
	for _, want := range []bool{true, false} {
		got, err := consumeMFARecoveryCode(1, hashRecoveryCode(codes[0]))
		must(err)
		if got != want {
			t.Fatalf("recovery accepted=%v", got)
		}
	}
	claim("replacement", 51, false)
	key := []byte("fixture")
	sealed, err := SealToken(base32NoPadding.EncodeToString(key))
	must(err)
	must(beginMFAEnrollment(1, sealed, "totp-sha1", 6, 30, 1))
	must(markMFASecretVerified(1, sealed, 52, codes))
	code := hotpValue(key, time.Now().Unix()/30, 6)
	run("ALTER TABLE user_mfa ADD CONSTRAINT reject_counter CHECK(last_used_counter <= 52)")
	checkReplayChallenge(t, code, 500)
	run("ALTER TABLE user_mfa DROP CONSTRAINT reject_counter")
	checkReplayChallenge(t, code, 200)
	checkReplayChallenge(t, code, 401)
	checkLocalEnrollment(t)
}

func startReplayDatabase(t *testing.T) string {
	t.Helper()
	image := os.Getenv("MFA_TEST_POSTGRES_IMAGE")
	if image == "" {
		t.Skip("set MFA_TEST_POSTGRES_IMAGE to run the Docker integration test")
	}
	password, err := generateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("POSTGRES_PASSWORD", password)
	out, err := exec.Command("docker", "run", "--rm", "-d", "-p", "127.0.0.1::5432", "-e", "POSTGRES_PASSWORD", image).Output()
	if err != nil {
		t.Fatalf("start test database: %v", err)
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() {
		if err := exec.Command("docker", "rm", "-f", id).Run(); err != nil {
			t.Error(err)
		}
	})
	out, err = exec.Command("docker", "port", id, "5432/tcp").Output()
	if err != nil {
		t.Fatal(err)
	}
	return "postgres://postgres:" + password + "@" + strings.TrimSpace(string(out)) + "/postgres?sslmode=disable&connect_timeout=2"

}
func connectReplayDatabase(t *testing.T, dsn string) {
	t.Helper()
	pool, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	db = pool
	for i := 0; i < 100; i++ {
		if db.Ping() == nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("database did not become ready")
}
func checkConcurrentConsumption(t *testing.T) {
	t.Helper()
	results := make(chan error, 12)
	start := make(chan struct{})
	for i := 0; i < cap(results); i++ {
		go func() {
			<-start
			ok, err := consumeMFACounter(1, "original", 101)
			if err == nil && !ok {
				err = sql.ErrNoRows
			}
			results <- err
		}()
	}
	close(start)
	wins := 0
	for i := 0; i < cap(results); i++ {
		if err := <-results; err == nil {
			wins++
		} else if !errors.Is(err, sql.ErrNoRows) {
			t.Error(err)
		}
	}
	if wins != 1 {
		t.Fatalf("concurrent successes: %d", wins)
	}

}
func checkReplayChallenge(t *testing.T, code string, want int) {
	t.Helper()
	pending := httptest.NewRecorder()
	if err := setPendingMFACookie(pending, "fixture-id", "fixture"); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/mfa/challenge", strings.NewReader(`{"code":"`+code+`"}`))
	r.Header.Set("Content-Type", "application/json")
	for _, cookie := range pending.Result().Cookies() {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	mfaChallengeVerifyHandler(w, r)
	if w.Code != want {
		t.Fatalf("challenge status %d, want %d", w.Code, want)
	}
	if want == 401 && !strings.Contains(w.Body.String(), "new authenticator code") {
		t.Fatal("missing retry guidance")
	}
	issued := false
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == sessionCookie && cookie.Value != "" {
			issued = true
		}
	}
	if issued != (want == 200) {
		t.Fatalf("unexpected session issuance for status %d", want)
	}
}
