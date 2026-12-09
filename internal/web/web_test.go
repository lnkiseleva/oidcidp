package web

import (
	"bytes"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"oidcidp/internal/password"
	"oidcidp/internal/store"
)

func TestAdministratorLifecycle(t *testing.T) {
	const username = "<operator>"
	const originalPassword = "  test password #  "
	dir := filepath.Join(t.TempDir(), "state")
	db := openTestStore(t, dir)
	defer db.Close()
	bootstrap := Bootstrap{Username: username, PasswordHash: password.Hash(originalPassword)}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	handler := New(db, bootstrap, false, logger)
	direct, err := sql.Open("sqlite", filepath.Join(dir, "oidcidp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()

	root := exchange(t, handler, httptest.NewRequest(http.MethodGet, "/", nil), http.StatusSeeOther)
	if root.Header().Get("Location") != "/setup" {
		t.Error("fresh install should direct operator to setup")
	}
	setupPage := exchange(t, handler, httptest.NewRequest(http.MethodGet, "/setup", nil), http.StatusOK)
	csrf := assertFormToken(t, setupPage, csrfCookie, false)
	if !strings.Contains(setupPage.Body.String(), `type="password"`) || strings.Contains(setupPage.Body.String(), originalPassword) {
		t.Error("setup should ask for the password without rendering it")
	}
	fields := url.Values{"password": {originalPassword}}
	exchange(t, handler, post("/setup", fields), http.StatusForbidden)
	exchange(t, handler, post("/setup?csrf="+csrf.Value, fields, csrf), http.StatusForbidden)
	fields.Set("csrf", csrf.Value)
	crossOrigin := post("/setup", fields, csrf)
	crossOrigin.Header.Set("Origin", "https://other.example")
	exchange(t, handler, crossOrigin, http.StatusForbidden)

	fields.Set("password", "")
	exchange(t, handler, post("/setup", fields, csrf), http.StatusUnauthorized)
	fields.Set("password", "incorrect")
	exchange(t, handler, post("/setup", fields, csrf), http.StatusUnauthorized)
	if _, err := db.AccountByUsername(t.Context(), username); !errors.Is(err, store.ErrAccountNotFound) {
		t.Fatal("invalid setup left an account")
	}

	sqlExec(t, direct, "CREATE TRIGGER reject_account BEFORE INSERT ON accounts BEGIN SELECT RAISE(ABORT, 'private trigger detail'); END")
	fields.Set("password", originalPassword)
	exchange(t, handler, post("/setup", fields, csrf), http.StatusInternalServerError)
	if complete, err := db.SetupComplete(t.Context()); complete || err != nil {
		t.Fatal("failed setup must stay open for a retry")
	}
	sqlExec(t, direct, "DROP TRIGGER reject_account")

	start := make(chan struct{})
	results := make(chan int, 2)
	for range 2 {
		go func() {
			<-start
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, post("/setup", fields, csrf))
			results <- rec.Code
		}()
	}
	close(start)
	counts := make(map[int]int)
	for range 2 {
		counts[<-results]++
	}
	if counts[http.StatusSeeOther] != 1 || counts[http.StatusGone] != 1 {
		t.Fatalf("concurrent completion returned %v", counts)
	}
	var count int
	if err := direct.QueryRowContext(t.Context(), "SELECT count(*) FROM accounts").Scan(&count); err != nil || count != 1 {
		t.Fatalf("concurrent setup wrote %d accounts: %v", count, err)
	}
	account, err := db.AccountByUsername(t.Context(), username)
	if err != nil || account.ID == "" || account.Role != store.RoleAdmin || account.PasswordHash != bootstrap.PasswordHash {
		t.Fatal("missing or invalid stored administrator credential")
	}
	exchange(t, handler, post("/setup", fields, csrf), http.StatusGone)
	exchange(t, handler, httptest.NewRequest(http.MethodGet, "/setup", nil), http.StatusGone)

	r := exchange(t, handler, httptest.NewRequest(http.MethodGet, "/admin", nil), http.StatusSeeOther)
	if r.Header().Get("Location") != "/login" {
		t.Error("unauthenticated admin request should direct operator to login")
	}
	loginPage := exchange(t, handler, httptest.NewRequest(http.MethodGet, "/login", nil), http.StatusOK)
	loginCSRF := assertFormToken(t, loginPage, csrfCookie, false)
	loginFields := url.Values{"username": {username}, "password": {originalPassword}}
	exchange(t, handler, post("/login", loginFields, loginCSRF), http.StatusForbidden)
	loginFields.Set("csrf", loginCSRF.Value)
	loginFields.Set("username", "missing")
	exchange(t, handler, post("/login", loginFields, loginCSRF), http.StatusUnauthorized)
	loginFields.Set("username", username)
	loginFields.Set("password", strings.TrimSpace(originalPassword))
	exchange(t, handler, post("/login", loginFields, loginCSRF), http.StatusUnauthorized)
	loginFields.Set("password", originalPassword)
	loggedIn := exchange(t, handler, post("/login", loginFields, loginCSRF), http.StatusSeeOther)
	if loggedIn.Header().Get("Location") != "/admin" {
		t.Error("successful login should direct operator to admin")
	}
	session := responseCookie(t, loggedIn, sessionCookie, false)
	if session.MaxAge != int(sessionLifetime.Seconds()) || session.Value == loginCSRF.Value {
		t.Error("expected a fresh session token with a bounded lifetime")
	}
	request := httptest.NewRequest(http.MethodGet, "/admin", nil)
	request.AddCookie(session)
	admin := exchange(t, handler, request, http.StatusOK)
	if !strings.Contains(admin.Body.String(), "Signed in as <strong>&lt;operator&gt;</strong>") {
		t.Error("admin page should display the escaped username")
	}
	sqlExec(t, direct, "UPDATE accounts SET role = 'user'")
	exchange(t, handler, request, http.StatusForbidden)
	exchange(t, handler, post("/login", loginFields, loginCSRF), http.StatusForbidden)
	sqlExec(t, direct, "UPDATE accounts SET role = 'admin'")

	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTestStore(t, dir)
	defer reopened.Close()
	restarted := New(reopened, Bootstrap{}, false, logger)
	exchange(t, restarted, post("/setup", fields, csrf), http.StatusGone)
	exchange(t, restarted, request, http.StatusSeeOther)
	exchange(t, restarted, post("/login", loginFields, loginCSRF), http.StatusSeeOther)
	persisted, err := reopened.AccountByUsername(t.Context(), username)
	if err != nil || persisted.ID != account.ID {
		t.Fatal("administrator identity changed after restart")
	}
	for _, secret := range []string{originalPassword, "private trigger detail", csrf.Value, session.Value, account.PasswordHash} {
		if strings.Contains(logs.String(), secret) {
			t.Error("an authentication secret or database error was written to the log")
		}
	}
}

func TestMemoryAdministratorLifecycle(t *testing.T) {
	const username, plain = "operator", "local test password"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bootstrap := Bootstrap{Username: username, PasswordHash: password.Hash(plain)}
	handler := New(&store.Memory{}, bootstrap, false, logger)
	setup := exchange(t, handler, httptest.NewRequest(http.MethodGet, "/setup", nil), http.StatusOK)
	csrf := assertFormToken(t, setup, csrfCookie, false)
	fields := url.Values{"csrf": {csrf.Value}, "password": {plain}}
	exchange(t, handler, post("/setup", fields, csrf), http.StatusSeeOther)
	exchange(t, handler, post("/setup", fields, csrf), http.StatusGone)
	fields.Set("username", username)
	login := exchange(t, handler, post("/login", fields, csrf), http.StatusSeeOther)
	session := responseCookie(t, login, sessionCookie, false)
	admin := httptest.NewRequest(http.MethodGet, "/admin", nil)
	admin.AddCookie(session)
	exchange(t, handler, admin, http.StatusOK)

	restarted := New(&store.Memory{}, bootstrap, false, logger)
	exchange(t, restarted, admin, http.StatusSeeOther)
	exchange(t, restarted, httptest.NewRequest(http.MethodGet, "/setup", nil), http.StatusOK)
}

func TestSecureCookiesAndRequestLimits(t *testing.T) {
	db := openTestStore(t, filepath.Join(t.TempDir(), "state"))
	defer db.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	const plain = "test password"
	bootstrap := Bootstrap{Username: "admin", PasswordHash: password.Hash(plain)}
	handler := New(db, bootstrap, false, logger)
	proxy := httptest.NewRequest(http.MethodGet, "/setup", nil)
	proxy.Header.Set("X-Forwarded-Proto", "https")
	csrf := assertFormToken(t, exchange(t, handler, proxy, http.StatusOK), csrfCookie, false)
	tls := httptest.NewRequest(http.MethodGet, "https://test.example/setup", nil)
	assertFormToken(t, exchange(t, handler, tls, http.StatusOK), "__Host-"+csrfCookie, true)
	secure := New(db, bootstrap, true, logger)
	secureCSRF := assertFormToken(t, exchange(t, secure, httptest.NewRequest(http.MethodGet, "/setup", nil), http.StatusOK), "__Host-"+csrfCookie, true)

	tooLarge := url.Values{"csrf": {csrf.Value}, "password": {strings.Repeat("a", maxFormBytes)}}
	exchange(t, handler, post("/setup", tooLarge, csrf), http.StatusRequestEntityTooLarge)
	json := httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader("{}"))
	json.Header.Set("Content-Type", "application/json")
	exchange(t, handler, json, http.StatusUnsupportedMediaType)

	fields := url.Values{"csrf": {csrf.Value}, "password": {"incorrect"}}
	for range maxAttemptsPerIP {
		exchange(t, handler, post("/setup", fields, csrf), http.StatusUnauthorized)
	}
	limited := exchange(t, handler, post("/setup", fields, csrf), http.StatusTooManyRequests)
	if limited.Header().Get("Retry-After") == "" {
		t.Error("rate limit response should advertise a retry interval")
	}

	fields.Set("csrf", secureCSRF.Value)
	fields.Set("password", plain)
	exchange(t, secure, post("/setup", fields, secureCSRF), http.StatusSeeOther)
	fields.Set("username", bootstrap.Username)
	login := exchange(t, secure, post("/login", fields, secureCSRF), http.StatusSeeOther)
	responseCookie(t, login, "__Host-"+sessionCookie, true)
}

func TestSessionExpiration(t *testing.T) {
	state := sessions{tokens: make(map[string]session)}
	now := time.Now()
	token, ok := state.create("account", now)
	if !ok || state.accountID(token, now.Add(sessionLifetime-time.Second)) != "account" {
		t.Fatal("session was not valid before its deadline")
	}
	if state.accountID(token, now.Add(sessionLifetime)) != "" || len(state.tokens) != 0 {
		t.Fatal("expired session was accepted or retained")
	}
}

func openTestStore(t *testing.T, dir string) *store.Store {
	t.Helper()
	db, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func sqlExec(t *testing.T, db *sql.DB, statement string) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), statement); err != nil {
		t.Fatal(err)
	}
}

func post(path string, fields url.Values, cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(fields.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	return r
}

func exchange(t *testing.T, handler http.Handler, request *http.Request, want int) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, request)
	if rec.Code != want {
		t.Fatalf("%s %s returned %d, want %d", request.Method, request.URL.Path, rec.Code, want)
	}
	return rec
}

func assertFormToken(t *testing.T, rec *httptest.ResponseRecorder, name string, secure bool) *http.Cookie {
	t.Helper()
	cookie := responseCookie(t, rec, name, secure)
	if !strings.Contains(rec.Body.String(), `name="csrf" value="`+cookie.Value+`"`) {
		t.Error("form token does not match its cookie")
	}
	return cookie
}

func responseCookie(t *testing.T, rec *httptest.ResponseRecorder, name string, secure bool) *http.Cookie {
	t.Helper()
	response := rec.Result()
	defer response.Body.Close()
	for _, cookie := range response.Cookies() {
		if cookie.Name == name {
			if !validToken(cookie.Value) || !cookie.HttpOnly || cookie.Secure != secure ||
				cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" || cookie.Domain != "" {
				t.Fatal("cookie has weak attributes")
			}
			return cookie
		}
	}
	t.Fatalf("response omitted %s cookie", name)
	return nil
}
