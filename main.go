package main

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

//go:embed webui
var webUI embed.FS

//go:embed etc
var etcFS embed.FS

//go:embed config.json.example
var exampleCfg []byte

const (
	sessionCookieName = "bedlock_session"
	csrfCookieName    = "csrf_token"
	sessionLifetime   = 30 * 24 * time.Hour
	maxBodyBytes      = 1 << 10 // 1 KiB

	initScriptPath     = "/etc/init.d/bedlock"
	configDirPath      = "/etc/bedlock"
	configFilePath     = "/etc/bedlock/config.json"
	sysupgradeConfPath = "/etc/sysupgrade.conf"
	uciDefaultsDir     = "/etc/uci-defaults"
	uciEnableName      = "99-bedlock-enable"
)

type Config struct {
	ShowClasses     []string `json:"show_classes"`
	HideClasses     []string `json:"hide_classes"`
	RefreshInterval int      `json:"refresh_interval"`
	Password        string   `json:"password,omitempty"`
	SessionKey      string   `json:"session_key,omitempty"`
}

type Client struct {
	ID      int    `json:"id"`
	MAC     string `json:"mac"`
	Alias   string `json:"alias"`
	Class   string `json:"class"`
	Blocked bool   `json:"blocked"`
}

var (
	configPath      string
	sessionKeyBytes []byte
	sessionKeyOnce  sync.Once
	tlsEnabled      bool
	loginLimiter    = newRateLimiter(15*time.Second, 5)
	writeLimiter    = newRateLimiter(60*time.Second, 30)
)

var (
	configMu     sync.RWMutex
	configLoaded bool
	configCache  Config
)

func defaultConfig() Config {
	return Config{
		ShowClasses:     []string{},
		HideClasses:     []string{},
		RefreshInterval: 30,
	}
}

func loadConfig() (Config, error) {
	configMu.RLock()
	if configLoaded {
		cfg := configCache
		configMu.RUnlock()
		return cfg, nil
	}
	configMu.RUnlock()
	return reloadConfig()
}

func reloadConfig() (Config, error) {
	configMu.Lock()
	defer configMu.Unlock()

	cfg := defaultConfig()
	data, err := os.ReadFile(configPath)
	if err != nil {
		if configLoaded {
			log.Printf("config: read error, using cached: %v", err)
			return configCache, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		if configLoaded {
			log.Printf("config: parse error, using cached: %v", err)
			return configCache, nil
		}
		return cfg, fmt.Errorf("parse config: %w", err)
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = 30
	}
	configCache = cfg
	configLoaded = true
	return cfg, nil
}

func saveConfig(cfg Config) error {
	configMu.Lock()
	defer configMu.Unlock()

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(configPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}
	tmp := configPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, configPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	configCache = cfg
	configLoaded = true
	return nil
}

func getSessionKey() []byte {
	sessionKeyOnce.Do(func() {
		cfg, err := loadConfig()
		if err != nil {
			log.Printf("getSessionKey: loadConfig failed, using defaults: %v", err)
			cfg = defaultConfig()
		}
		if cfg.SessionKey != "" {
			key, err := hex.DecodeString(cfg.SessionKey)
			if err != nil {
				log.Fatalf("invalid session key in config: %v", err)
			}
			sessionKeyBytes = key
			return
		}
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			log.Fatalf("failed to generate session key: %v", err)
		}
		sessionKeyBytes = buf
		cfg.SessionKey = hex.EncodeToString(buf)
		if err := saveConfig(cfg); err != nil {
			log.Printf("warning: failed to persist session key: %v (sessions will not survive restart)", err)
		}
	})
	return sessionKeyBytes
}

func generateSessionToken() (string, error) {
	key := getSessionKey()
	now := time.Now()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("rand.Read: %w", err)
	}
	claims := jwt.RegisteredClaims{
		ExpiresAt: jwt.NewNumericDate(now.Add(sessionLifetime)),
		IssuedAt:  jwt.NewNumericDate(now),
		ID:        hex.EncodeToString(nonce),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(key)
}

func validateSessionToken(tokenStr string) bool {
	key := getSessionKey()
	token, err := jwt.Parse(tokenStr, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return key, nil
	})
	return err == nil && token.Valid
}

func runUCIShow() string {
	cmd := exec.Command("uci", "show", "gl-client")
	out, err := cmd.CombinedOutput()
	if err != nil {
		if !strings.Contains(string(out), "Entry not found") {
			log.Printf("uci show gl-client: %v", err)
		}
		return ""
	}
	return string(out)
}

var uciLineRE = regexp.MustCompile(`gl-client\.@client\[(\d+)\]\.(\w+)='(.*?)'\s*$`)

func parseUCIShow(output string) map[int]map[string]string {
	clients := make(map[int]map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := uciLineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		idx, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		key := m[2]
		val := m[3]
		if _, ok := clients[idx]; !ok {
			clients[idx] = make(map[string]string)
		}
		clients[idx][key] = unescapeUCI(val)
	}
	return clients
}

func unescapeUCI(val string) string {
	return strings.ReplaceAll(val, "'\\''", "'")
}

var macRE = regexp.MustCompile(`^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`)

var blockedMACRE = regexp.MustCompile(`'(([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})'`)

func getBlockedMACs() map[string]bool {
	blocked := make(map[string]bool)
	cmd := exec.Command("uci", "show", "gl-black_white_list.black.mac")
	out, err := cmd.CombinedOutput()
	if err != nil {
		if !strings.Contains(string(out), "Entry not found") {
			log.Printf("uci show blocked: %v", err)
		}
		return blocked
	}
	for _, m := range blockedMACRE.FindAllStringSubmatch(string(out), -1) {
		blocked[strings.ToUpper(m[1])] = true
	}
	return blocked
}

type BlockRequest struct {
	MAC   string `json:"mac"`
	Block bool   `json:"block"`
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("json encode: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]interface{}{"ok": false, "error": msg})
}

func blockHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var req BlockRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	mac := strings.ToUpper(req.MAC)
	if !macRE.MatchString(mac) {
		http.Error(w, "invalid mac", http.StatusBadRequest)
		return
	}

	var cmd *exec.Cmd
	if req.Block {
		cmd = exec.Command("uci", "add_list", "gl-black_white_list.black.mac="+mac)
	} else {
		cmd = exec.Command("uci", "del_list", "gl-black_white_list.black.mac="+mac)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Printf("uci block (%v): %s", err, string(out))
		http.Error(w, "uci command failed", http.StatusInternalServerError)
		return
	}
	if out, err := exec.Command("uci", "commit", "gl-black_white_list").CombinedOutput(); err != nil {
		log.Printf("uci commit: %s", string(out))
		http.Error(w, "uci commit failed", http.StatusInternalServerError)
		return
	}
	if out, err := exec.Command("/etc/init.d/gl-black_white_list", "restart").CombinedOutput(); err != nil {
		log.Printf("restart gl-black_white_list failed: %s", string(out))
		http.Error(w, "service restart failed", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "mac": mac, "blocked": req.Block})
}

func hashPassword(pw string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

func checkPassword(stored, input string) bool {
	if stored == "" {
		return false
	}
	if pwIsBcrypt(stored) {
		return bcrypt.CompareHashAndPassword([]byte(stored), []byte(input)) == nil
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(input)) == 1
}

func pwIsBcrypt(s string) bool {
	return strings.HasPrefix(s, "$2a$") || strings.HasPrefix(s, "$2b$") || strings.HasPrefix(s, "$2y$")
}

func checkSameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		return u.Host == r.Host && isPrivateOrigin(origin)
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		u, err := url.Parse(ref)
		if err != nil {
			return false
		}
		origin = u.Scheme + "://" + u.Host
		return u.Host == r.Host && isPrivateOrigin(origin)
	}
	return true
}

func newCSRFToken() ([]byte, error) {
	t := make([]byte, 32)
	if _, err := rand.Read(t); err != nil {
		return nil, fmt.Errorf("rand.Read for csrf: %w", err)
	}
	return t, nil
}

func setSessionCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   tlsEnabled,
		SameSite: http.SameSiteLaxMode,
	})
}

func setCSRFCookie(w http.ResponseWriter, token []byte) {
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    hex.EncodeToString(token),
		Path:     "/",
		Secure:   tlsEnabled,
		HttpOnly: false,
		SameSite: http.SameSiteLaxMode,
	})
}

func requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg, err := loadConfig()
		if err != nil {
			log.Printf("requireAuth: config error: %v", err)
			http.Error(w, "server configuration error", http.StatusServiceUnavailable)
			return
		}
		if cfg.Password == "" {
			next(w, r)
			return
		}
		cookie, err := r.Cookie(sessionCookieName)
		if err == nil && validateSessionToken(cookie.Value) {
			next(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		} else {
			next(w, r)
		}
	}
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ip := r.RemoteAddr
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	if !loginLimiter.allowed(ip) {
		http.Error(w, "too many attempts", http.StatusTooManyRequests)
		return
	}

	if !checkSameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	cfg, err := loadConfig()
	if err != nil {
		log.Printf("loginHandler: config error: %v", err)
		http.Error(w, "server configuration error", http.StatusServiceUnavailable)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, "bad request")
		return
	}
	pw := r.FormValue("password")
	if pw == "" || !checkPassword(cfg.Password, pw) {
		loginLimiter.recordFailure(ip)
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	if !pwIsBcrypt(cfg.Password) {
		if hashed, err := hashPassword(pw); err == nil {
			cfg.Password = hashed
			if err := saveConfig(cfg); err != nil {
				log.Printf("failed to save upgraded password: %v", err)
			}
		} else {
			log.Printf("failed to hash password for upgrade: %v", err)
		}
	}

	token, err := generateSessionToken()
	if err != nil {
		log.Printf("generateSessionToken: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	csrf, err := newCSRFToken()
	if err != nil {
		log.Printf("newCSRFToken: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	setSessionCookie(w, token, int(sessionLifetime/time.Second))
	setCSRFCookie(w, csrf)

	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	authEnabled := true
	if cfg, err := loadConfig(); err == nil {
		authEnabled = cfg.Password != ""
	}
	setSessionCookie(w, "", -1)
	setCSRFCookie(w, nil)
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "auth": authEnabled})
}

func webUIHandler(w http.ResponseWriter, r *http.Request) {
	data, err := webUI.ReadFile("webui/index.html")
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if _, err := w.Write(data); err != nil {
		log.Printf("webui write: %v", err)
	}
}

func clientsHandler(w http.ResponseWriter, r *http.Request) {
	cfg, err := loadConfig()
	if err != nil {
		log.Printf("clientsHandler: config error: %v", err)
		cfg = defaultConfig()
	}
	output := runUCIShow()
	clients := parseUCIShow(output)
	blocked := getBlockedMACs()

	ids := make([]int, 0, len(clients))
	for idx := range clients {
		ids = append(ids, idx)
	}
	sort.Ints(ids)

	var rows []Client
	for _, idx := range ids {
		c := clients[idx]
		mac := strings.ToUpper(c["mac"])
		rows = append(rows, Client{
			ID:      idx,
			MAC:     mac,
			Alias:   c["alias"],
			Class:   c["class"],
			Blocked: blocked[mac],
		})
	}

	hideSet := make(map[string]bool)
	for _, h := range cfg.HideClasses {
		hideSet[strings.ToLower(h)] = true
	}
	showSet := make(map[string]bool)
	for _, s := range cfg.ShowClasses {
		showSet[strings.ToLower(s)] = true
	}

	var filtered []Client
	for _, cl := range rows {
		cls := strings.ToLower(cl.Class)
		if len(showSet) > 0 && !showSet[cls] {
			continue
		}
		if hideSet[cls] {
			continue
		}
		filtered = append(filtered, cl)
	}

	if filtered == nil {
		filtered = []Client{}
	}

	writeJSON(w, http.StatusOK, filtered)
}

func cors(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && isPrivateOrigin(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Add("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token")
		}
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}

func isPrivateOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	ips, err := net.LookupHost(host)
	if err != nil {
		return false
	}
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
			return true
		}
	}
	return false
}

func logRequest(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		lrw := &loggingResponseWriter{ResponseWriter: w, status: http.StatusOK}
		next(lrw, r)
		log.Printf("%s %s %d", r.Method, r.URL.Path, lrw.status)
	}
}

type loggingResponseWriter struct {
	http.ResponseWriter
	status int
}

func (lrw *loggingResponseWriter) WriteHeader(code int) {
	lrw.status = code
	lrw.ResponseWriter.WriteHeader(code)
}

func recoverer(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("panic in %s %s: %v\n%s", r.Method, r.URL.Path, rec, debug.Stack())
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next(w, r)
	}
}

func securityHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "interest-cohort=()")
		if r.TLS != nil || tlsEnabled {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next(w, r)
	}
}

func writeLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := r.RemoteAddr
		if host, _, err := net.SplitHostPort(ip); err == nil {
			ip = host
		}
		if !writeLimiter.allow(ip) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

func resolveConfigPath(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	if p := os.Getenv("CONFIG_PATH"); p != "" {
		return p
	}
	if _, err := os.Stat(configFilePath); err == nil {
		return configFilePath
	}
	return "config.json"
}

func csrfProtect(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			if _, err := r.Cookie(csrfCookieName); err != nil {
				token, err := newCSRFToken()
				if err != nil {
					log.Printf("newCSRFToken: %v", err)
					http.Error(w, "internal error", http.StatusInternalServerError)
					return
				}
				setCSRFCookie(w, token)
			}
			next(w, r)
			return
		}
		cookie, err := r.Cookie(csrfCookieName)
		if err != nil {
			http.Error(w, "csrf token missing", http.StatusForbidden)
			return
		}
		header := r.Header.Get("X-CSRF-Token")
		if header == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(header)) != 1 {
			http.Error(w, "invalid csrf token", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

type rateLimiter struct {
	mu       sync.Mutex
	entries  map[string][]time.Time
	window   time.Duration
	max      int
	stop     chan struct{}
	stopOnce sync.Once
}

func newRateLimiter(window time.Duration, max int) *rateLimiter {
	rl := &rateLimiter{
		entries: make(map[string][]time.Time),
		window:  window,
		max:     max,
		stop:    make(chan struct{}),
	}
	go rl.cleanup()
	return rl
}

func (rl *rateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	valid := rl.prune(ip, now.Add(-rl.window))
	if len(valid) >= rl.max {
		return false
	}
	rl.entries[ip] = append(valid, now)
	return true
}

// allowed reports whether ip is under the limit without recording an attempt.
func (rl *rateLimiter) allowed(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.prune(ip, time.Now().Add(-rl.window))) < rl.max
}

func (rl *rateLimiter) recordFailure(ip string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	rl.prune(ip, now.Add(-rl.window))
	rl.entries[ip] = append(rl.entries[ip], now)
}

// prune drops attempts older than cutoff and stores the remainder.
// The caller must hold rl.mu.
func (rl *rateLimiter) prune(ip string, cutoff time.Time) []time.Time {
	attempts := rl.entries[ip]
	valid := attempts[:0]
	for _, t := range attempts {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	rl.entries[ip] = valid
	return valid
}

func (rl *rateLimiter) cleanup() {
	t := time.NewTicker(rl.window)
	defer t.Stop()
	for {
		select {
		case <-rl.stop:
			return
		case <-t.C:
			rl.mu.Lock()
			cutoff := time.Now().Add(-rl.window)
			for ip := range rl.entries {
				if len(rl.prune(ip, cutoff)) == 0 {
					delete(rl.entries, ip)
				}
			}
			rl.mu.Unlock()
		}
	}
}

func (rl *rateLimiter) Stop() {
	rl.stopOnce.Do(func() {
		close(rl.stop)
	})
}

func cmdInstall(binaryDir string) error {
	info, err := os.Stat(binaryDir)
	if err != nil {
		return fmt.Errorf("stat %s: %w", binaryDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", binaryDir)
	}

	binaryPath := filepath.Join(binaryDir, "bedlock")
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("get executable path: %w", err)
	}
	if sameFile(exe, binaryPath) {
		log.Printf("binary already at %s", binaryPath)
	} else if err := installBinary(exe, binaryPath); err != nil {
		return err
	} else {
		log.Printf("installed binary to %s", binaryPath)
	}

	initTemplate, err := etcFS.ReadFile("etc/init.d/bedlock")
	if err != nil {
		return fmt.Errorf("read init template: %w", err)
	}
	initContent := strings.ReplaceAll(string(initTemplate), "@BINARY@", binaryPath)

	if err := os.WriteFile(initScriptPath, []byte(initContent), 0755); err != nil {
		return fmt.Errorf("write %s: %w", initScriptPath, err)
	}
	log.Printf("installed init script to %s", initScriptPath)

	if err := os.MkdirAll(configDirPath, 0700); err != nil {
		return fmt.Errorf("create %s: %w", configDirPath, err)
	}

	if _, err := os.Stat(configFilePath); os.IsNotExist(err) {
		if err := os.WriteFile(configFilePath, exampleCfg, 0600); err != nil {
			return fmt.Errorf("write %s: %w", configFilePath, err)
		}
		log.Printf("created %s from example", configFilePath)
		log.Println("WARNING: set a password in the config file to enable authentication")
	}

	uciFile, err := installUCIEnable(uciDefaultsDir)
	if err != nil {
		return err
	}
	log.Printf("installed %s", uciFile)

	if err := ensureSysupgradeEntries(sysupgradeConfPath, binaryPath, configFilePath, initScriptPath, uciFile); err != nil {
		return err
	}

	return nil
}

func installUCIEnable(defaultsDir string) (string, error) {
	if err := os.MkdirAll(defaultsDir, 0755); err != nil {
		return "", fmt.Errorf("create %s: %w", defaultsDir, err)
	}
	path := filepath.Join(defaultsDir, uciEnableName)
	content := "#!/bin/sh\n" + initScriptPath + " enable\n"
	if err := os.WriteFile(path, []byte(content), 0755); err != nil {
		return "", fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Chmod(path, 0755); err != nil {
		return "", fmt.Errorf("chmod %s: %w", path, err)
	}
	return path, nil
}

func ensureSysupgradeEntries(confPath string, paths ...string) error {
	data, err := os.ReadFile(confPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", confPath, err)
	}

	have := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		have[strings.TrimSpace(line)] = true
	}

	var missing []string
	for _, p := range paths {
		if !have[p] {
			missing = append(missing, p)
			have[p] = true
		}
	}
	if len(missing) == 0 {
		return nil
	}

	var b strings.Builder
	b.Write(data)
	if len(data) > 0 && data[len(data)-1] != '\n' {
		b.WriteByte('\n')
	}
	for _, p := range missing {
		b.WriteString(p)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(confPath, []byte(b.String()), 0644); err != nil {
		return fmt.Errorf("write %s: %w", confPath, err)
	}
	log.Printf("added to %s: %s", confPath, strings.Join(missing, ", "))
	return nil
}

func removeSysupgradeEntries(confPath string, paths ...string) error {
	data, err := os.ReadFile(confPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", confPath, err)
	}

	remove := make(map[string]bool, len(paths))
	for _, p := range paths {
		remove[p] = true
	}

	var kept []string
	changed := false
	for _, line := range strings.Split(string(data), "\n") {
		if remove[strings.TrimSpace(line)] {
			changed = true
			continue
		}
		kept = append(kept, line)
	}
	if !changed {
		return nil
	}
	if err := os.WriteFile(confPath, []byte(strings.Join(kept, "\n")), 0644); err != nil {
		return fmt.Errorf("write %s: %w", confPath, err)
	}
	log.Printf("removed from %s: %s", confPath, strings.Join(paths, ", "))
	return nil
}

func sameFile(a, b string) bool {
	ai, err := os.Stat(a)
	if err != nil {
		return false
	}
	bi, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(ai, bi)
}

// installBinary copies src to a temporary file next to dst and renames it into
// place, so the destination can be replaced while it is running.
func installBinary(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer func() { _ = in.Close() }()

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".bedlock-*")
	if err != nil {
		return fmt.Errorf("create temp binary: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("copy to %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpName, err)
	}
	if err := os.Chmod(tmpName, 0755); err != nil {
		return fmt.Errorf("chmod %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("install %s: %w", dst, err)
	}
	return nil
}

func cmdUninstall(binaryDir string) error {
	binaryPath := filepath.Join(binaryDir, "bedlock")
	uciFile := filepath.Join(uciDefaultsDir, uciEnableName)

	if _, err := os.Stat(initScriptPath); err == nil {
		runServiceCommand(initScriptPath, "stop")
		runServiceCommand(initScriptPath, "disable")
	}
	if err := os.Remove(initScriptPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", initScriptPath, err)
	}
	log.Printf("removed %s", initScriptPath)

	if err := os.Remove(uciFile); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", uciFile, err)
	}
	log.Printf("removed %s", uciFile)

	if err := removeSysupgradeEntries(sysupgradeConfPath, binaryPath, configFilePath, initScriptPath, uciFile); err != nil {
		return err
	}

	if err := os.Remove(binaryPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", binaryPath, err)
	}
	log.Printf("removed %s", binaryPath)

	return nil
}

func runServiceCommand(initPath, action string) {
	if out, err := exec.Command(initPath, action).CombinedOutput(); err != nil {
		log.Printf("%s %s: %v: %s", initPath, action, err, strings.TrimSpace(string(out)))
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `Usage: bedlock [command] [options]

Commands:
  install    Install the binary, init script, and default config
  uninstall  Stop the service and remove the binary and init script

For server options, run: bedlock [options]
`)
	flag.PrintDefaults()
}

func main() {
	configFlag := flag.String("config", "", "path to config file")
	tlsCert := flag.String("tls-cert", "", "path to TLS certificate")
	tlsKey := flag.String("tls-key", "", "path to TLS private key")

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "install":
			installFlags := flag.NewFlagSet("install", flag.ExitOnError)
			binaryDir := installFlags.String("binary-path", "/usr/bin/", "directory to install the bedlock binary")
			_ = installFlags.Parse(os.Args[2:]) // ExitOnError: errors already exit
			if err := cmdInstall(*binaryDir); err != nil {
				log.Fatal(err)
			}
			return
		case "uninstall":
			uninstallFlags := flag.NewFlagSet("uninstall", flag.ExitOnError)
			binaryDir := uninstallFlags.String("binary-path", "/usr/bin/", "directory the bedlock binary is installed in")
			_ = uninstallFlags.Parse(os.Args[2:]) // ExitOnError: errors already exit
			if err := cmdUninstall(*binaryDir); err != nil {
				log.Fatal(err)
			}
			return
		case "-h", "--help", "help":
			usage()
			os.Exit(0)
		}
	}

	flag.Parse()

	configPath = resolveConfigPath(*configFlag)

	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		if err := saveConfig(defaultConfig()); err != nil {
			log.Fatalf("failed to create initial config at %s: %v", configPath, err)
		}
		log.Printf("WARNING: created initial config at %s with no password", configPath)
		log.Printf("WARNING: set a password in the config file to enable authentication")
	} else if err != nil {
		log.Fatalf("failed to stat config: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/login", recoverer(securityHeaders(cors(logRequest(loginHandler)))))
	mux.HandleFunc("/logout", recoverer(securityHeaders(cors(logRequest(csrfProtect(logoutHandler))))))
	mux.HandleFunc("/api/clients", recoverer(securityHeaders(cors(logRequest(requireAuth(clientsHandler))))))
	mux.HandleFunc("/api/block", recoverer(securityHeaders(cors(logRequest(requireAuth(csrfProtect(writeLimit(blockHandler))))))))
	mux.HandleFunc("/", recoverer(securityHeaders(cors(logRequest(requireAuth(webUIHandler))))))

	addr := os.Getenv("PORT")
	if addr == "" {
		addr = "9090"
	}
	if !strings.HasPrefix(addr, ":") {
		addr = ":" + addr
	}

	server := &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	if *tlsCert != "" && *tlsKey != "" {
		tlsEnabled = true
		log.Printf("listening on %s (TLS)", addr)
		log.Fatal(server.ListenAndServeTLS(*tlsCert, *tlsKey))
	} else {
		log.Printf("listening on %s (PLAINTEXT - credentials will be exposed on the network)", addr)
		log.Fatal(server.ListenAndServe())
	}
}
