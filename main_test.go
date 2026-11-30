package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestCheckSameOrigin(t *testing.T) {
	tests := []struct {
		name   string
		origin string
		host   string
		want   bool
	}{
		{"empty origin allowed", "", "192.168.1.1:9090", true},
		{"matching private origin", "http://192.168.1.1:9090", "192.168.1.1:9090", true},
		{"non-matching host", "http://attacker.com:9090", "192.168.1.1:9090", false},
		{"public origin", "http://1.2.3.4:9090", "1.2.3.4:9090", false},
		{"loopback", "http://127.0.0.1:9090", "127.0.0.1:9090", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "http://"+tt.host+"/login", nil)
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			got := checkSameOrigin(req)
			if got != tt.want {
				t.Errorf("checkSameOrigin(origin=%q, host=%q) = %v, want %v",
					tt.origin, tt.host, got, tt.want)
			}
		})
	}
}

func TestBlockHandlerBodyLimit(t *testing.T) {
	body := strings.Repeat("A", 2048)
	req := httptest.NewRequest("POST", "/api/block", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	blockHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for oversized body, got %d", rec.Code)
	}
}

func TestMacValidation(t *testing.T) {
	tests := []struct {
		mac  string
		want bool
	}{
		{"AA:BB:CC:DD:EE:FF", true},
		{"aa:bb:cc:dd:ee:ff", true},
		{"AA:BB:CC:DD:EE", false},
		{"AA:BB:CC:DD:EE:FF:GG", false},
		{"not-a-mac", false},
		{"", false},
	}
	for _, tt := range tests {
		got := macRE.MatchString(tt.mac)
		if got != tt.want {
			t.Errorf("macRE.MatchString(%q) = %v, want %v", tt.mac, got, tt.want)
		}
	}
}

func TestUCIRegex(t *testing.T) {
	tests := []struct {
		line  string
		match bool
	}{
		{`gl-client.@client[0].mac='AA:BB:CC:DD:EE:FF'`, true},
		{`gl-client.@client[12].alias='John'\''s Phone'`, true},
		{`gl-client.@client[0].mac='AA:BB:CC:DD:EE:FF' extra`, false},
		{`not-a-line`, false},
		{`gl-client.@client[0].mac='AA:BB:CC:DD:EE:FF`, false},
	}
	for _, tt := range tests {
		got := uciLineRE.MatchString(tt.line)
		if got != tt.match {
			t.Errorf("uciLineRE.MatchString(%q) = %v, want %v", tt.line, got, tt.match)
		}
	}
}

func TestPasswordCheckEmpty(t *testing.T) {
	if checkPassword("", "anything") {
		t.Error("empty stored password should never match")
	}
	if !checkPassword("secret", "secret") {
		t.Error("matching plaintext passwords should pass")
	}
}

func TestLoginHandlerPlaintext(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "config.json")
	cfg := defaultConfig()
	cfg.Password = "testpass"
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgFile, data, 0600); err != nil {
		t.Fatal(err)
	}

	oldPath := configPath
	oldLoaded := configLoaded
	oldCache := configCache
	defer func() {
		configPath = oldPath
		configLoaded = oldLoaded
		configCache = oldCache
	}()

	configPath = cfgFile
	configLoaded = false

	body := "password=testpass"
	req := httptest.NewRequest("POST", "/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	loginHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["ok"] != true {
		t.Errorf("expected ok:true, got %v", resp)
	}

	cookies := rec.Result().Cookies()
	var hasSession, hasCSRF bool
	for _, c := range cookies {
		if c.Name == sessionCookieName && c.Value != "" {
			hasSession = true
		}
		if c.Name == csrfCookieName && c.Value != "" {
			hasCSRF = true
		}
	}
	if !hasSession {
		t.Error("expected session cookie")
	}
	if !hasCSRF {
		t.Error("expected csrf cookie")
	}
}

func TestLoginHandlerWrongPassword(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "config.json")
	cfg := defaultConfig()
	cfg.Password = "correctpass"
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgFile, data, 0600); err != nil {
		t.Fatal(err)
	}

	oldPath := configPath
	oldLoaded := configLoaded
	oldCache := configCache
	defer func() {
		configPath = oldPath
		configLoaded = oldLoaded
		configCache = oldCache
	}()

	configPath = cfgFile
	configLoaded = false

	body := "password=wrongpass"
	req := httptest.NewRequest("POST", "/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	loginHandler(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["ok"] != false || resp["error"] != "unauthorized" {
		t.Errorf("expected unauthorized, got %v", resp)
	}
}

func TestLoginHandlerWithMiddlewareChain(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "config.json")
	cfg := defaultConfig()
	cfg.Password = "testpass"
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgFile, data, 0600); err != nil {
		t.Fatal(err)
	}

	oldPath := configPath
	oldLoaded := configLoaded
	oldCache := configCache
	defer func() {
		configPath = oldPath
		configLoaded = oldLoaded
		configCache = oldCache
	}()
	configPath = cfgFile
	configLoaded = false

	mux := http.NewServeMux()
	mux.HandleFunc("/login", recoverer(securityHeaders(cors(logRequest(loginHandler)))))
	ts := httptest.NewServer(mux)
	defer ts.Close()

	body := "password=testpass"
	resp, err := http.Post(ts.URL+"/login", "application/x-www-form-urlencoded", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d: %s", resp.StatusCode, string(respBody))
	}

	var respJSON map[string]interface{}
	if err := json.Unmarshal(respBody, &respJSON); err != nil {
		t.Fatal(err)
	}
	if respJSON["ok"] != true {
		t.Errorf("expected ok:true, got %v", respJSON)
	}

	cookies := resp.Cookies()
	var hasSession, hasCSRF bool
	for _, c := range cookies {
		if c.Name == sessionCookieName && c.Value != "" {
			hasSession = true
		}
		if c.Name == csrfCookieName && c.Value != "" {
			hasCSRF = true
		}
	}
	if !hasSession {
		t.Error("expected session cookie")
	}
	if !hasCSRF {
		t.Error("expected csrf cookie")
	}
}

func TestSessionTokenRoundtrip(t *testing.T) {
	tok, err := generateSessionToken()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !validateSessionToken(tok) {
		t.Error("newly generated token should validate")
	}

	// Should be a valid JWT
	key := getSessionKey()
	parsed, err := jwt.Parse(tok, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return key, nil
	})
	if err != nil {
		t.Errorf("token should be a valid JWT: %v", err)
	}
	if !parsed.Valid {
		t.Error("parsed JWT should be valid")
	}

	// JWT format: 3 dot-separated base64url parts
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT parts, got %d", len(parts))
	}
	for i, p := range parts[:2] {
		if _, err := base64.RawURLEncoding.DecodeString(p); err != nil {
			t.Errorf("part %d is not valid base64url: %v", i, err)
		}
	}

	// Tampered signature should not validate
	parts[2] = "deadbeef"
	if validateSessionToken(strings.Join(parts, ".")) {
		t.Error("tampered token should not validate")
	}

	// Expired token should not validate
	expiredClaims := jwt.RegisteredClaims{
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(-1 * time.Hour)),
	}
	expiredTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, expiredClaims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if validateSessionToken(expiredTok) {
		t.Error("expired token should not validate")
	}
}

func TestRequireAuthConfigError(t *testing.T) {
	oldPath := configPath
	oldLoaded := configLoaded
	oldCache := configCache
	defer func() {
		configPath = oldPath
		configLoaded = oldLoaded
		configCache = oldCache
	}()

	configPath = "/tmp/nonexistent_config_xyz_12345.json"
	configLoaded = false

	called := false
	handler := requireAuth(func(w http.ResponseWriter, r *http.Request) {
		called = true
	})
	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 on config error, got %d", rec.Code)
	}
	if called {
		t.Error("next handler should not be called on config error")
	}
}

func TestSameFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bedlock")
	if err := os.WriteFile(path, []byte("bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if !sameFile(path, path) {
		t.Error("same path should be the same file")
	}
	if sameFile(path, filepath.Join(filepath.Dir(path), "other")) {
		t.Error("missing file should not compare equal")
	}
}

func TestInstallBinary(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "new")
	if err := os.WriteFile(src, []byte("new binary"), 0700); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "bedlock")
	if err := os.WriteFile(dst, []byte("old binary"), 0755); err != nil {
		t.Fatal(err)
	}

	if err := installBinary(src, dst); err != nil {
		t.Fatalf("installBinary: %v", err)
	}
	data, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "new binary" {
		t.Errorf("destination content = %q, want %q", string(data), "new binary")
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0755 {
		t.Errorf("destination mode = %v, want 0755", info.Mode().Perm())
	}
}

func TestInstallUCIEnableExecutable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, uciEnableName)
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}

	got, err := installUCIEnable(dir)
	if err != nil {
		t.Fatalf("installUCIEnable: %v", err)
	}
	if got != path {
		t.Errorf("path = %q, want %q", got, path)
	}

	data, err := os.ReadFile(got)
	if err != nil {
		t.Fatal(err)
	}
	want := "#!/bin/sh\n/etc/init.d/bedlock enable\n"
	if string(data) != want {
		t.Errorf("content = %q, want %q", string(data), want)
	}

	info, err := os.Stat(got)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0111 == 0 {
		t.Errorf("mode = %v, want executable", info.Mode().Perm())
	}
}

func TestSysupgradeEntries(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "sysupgrade.conf")
	initial := "# keep this\n/etc/config/network\n/etc/init.d/bedlock"
	if err := os.WriteFile(conf, []byte(initial), 0644); err != nil {
		t.Fatal(err)
	}

	paths := []string{
		"/usr/bin/bedlock",
		configFilePath,
		initScriptPath,
		"/etc/uci-defaults/" + uciEnableName,
	}
	if err := ensureSysupgradeEntries(conf, paths...); err != nil {
		t.Fatalf("ensureSysupgradeEntries: %v", err)
	}

	data, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	for _, p := range paths {
		if got := strings.Count(content, p+"\n"); got != 1 {
			t.Errorf("%q appears %d times, want 1\n%s", p, got, content)
		}
	}
	if !strings.Contains(content, "# keep this") || !strings.Contains(content, "/etc/config/network") {
		t.Errorf("existing entries lost:\n%s", content)
	}

	if err := ensureSysupgradeEntries(conf, paths...); err != nil {
		t.Fatalf("second ensureSysupgradeEntries: %v", err)
	}
	again, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != content {
		t.Errorf("ensureSysupgradeEntries is not idempotent:\nbefore:\n%s\nafter:\n%s", content, again)
	}

	if err := removeSysupgradeEntries(conf, paths...); err != nil {
		t.Fatalf("removeSysupgradeEntries: %v", err)
	}
	removed, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	content = string(removed)
	for _, p := range paths {
		if strings.Contains(content, p) {
			t.Errorf("%q still present after removal:\n%s", p, content)
		}
	}
	if !strings.Contains(content, "# keep this") || !strings.Contains(content, "/etc/config/network") {
		t.Errorf("unrelated entries lost:\n%s", content)
	}
}

func TestRateLimiterCountsOnlyFailures(t *testing.T) {
	rl := newRateLimiter(time.Hour, 2)
	defer rl.Stop()

	for i := 0; i < 10; i++ {
		if !rl.allowed("203.0.113.1") {
			t.Fatal("successful checks should not consume attempts")
		}
	}
	rl.recordFailure("203.0.113.1")
	rl.recordFailure("203.0.113.1")
	if rl.allowed("203.0.113.1") {
		t.Error("expected limiter to block after max failures")
	}
	if !rl.allowed("203.0.113.2") {
		t.Error("limiter should track failures per IP")
	}
}

func TestLogoutHandlerAuthFlag(t *testing.T) {
	tests := []struct {
		name     string
		password string
		wantAuth bool
	}{
		{"auth disabled", "", false},
		{"auth enabled", "secret", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfgFile := filepath.Join(t.TempDir(), "config.json")
			cfg := defaultConfig()
			cfg.Password = tt.password
			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfgFile, data, 0600); err != nil {
				t.Fatal(err)
			}

			oldPath := configPath
			oldLoaded := configLoaded
			oldCache := configCache
			defer func() {
				configPath = oldPath
				configLoaded = oldLoaded
				configCache = oldCache
			}()
			configPath = cfgFile
			configLoaded = false

			req := httptest.NewRequest("POST", "/logout", nil)
			rec := httptest.NewRecorder()
			logoutHandler(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", rec.Code)
			}
			var resp map[string]interface{}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp["auth"] != tt.wantAuth {
				t.Errorf("auth = %v, want %v", resp["auth"], tt.wantAuth)
			}
		})
	}
}
