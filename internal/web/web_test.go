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
	newUserFields := url.Values{"username": {"forbidden"}, "password": {"temporary"}, "csrf": {loginCSRF.Value}}
	exchange(t, handler, post("/admin/users", newUserFields, session, loginCSRF), http.StatusForbidden)
	if _, err := db.AccountByUsername(t.Context(), "forbidden"); !errors.Is(err, store.ErrAccountNotFound) {
		t.Fatal("a session without administrator rights created a user")
	}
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

func TestAdministratorCreatesUserAccounts(t *testing.T) {
	for _, mode := range []string{"memory", "sqlite"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			var storage Storage = &store.Memory{}
			if mode == "sqlite" {
				db := openTestStore(t, dir)
				defer db.Close()
				storage = db
			}
			const admin, adminPassword = "operator", "administrator password"
			const username, temporaryPassword = "<new-user>", "temporary password"
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			if err := storage.CreateInitialAdmin(t.Context(), admin, password.Hash(adminPassword)); err != nil {
				t.Fatal(err)
			}
			handler := New(storage, Bootstrap{}, false, logger)
			signIn := func(handler http.Handler) *http.Cookie {
				login := exchange(t, handler, httptest.NewRequest(http.MethodGet, "/login", nil), http.StatusOK)
				csrf := assertFormToken(t, login, csrfCookie, false)
				fields := url.Values{"username": {admin}, "password": {adminPassword}, "csrf": {csrf.Value}}
				signedIn := exchange(t, handler, post("/login", fields, csrf), http.StatusSeeOther)
				return responseCookie(t, signedIn, sessionCookie, false)
			}
			adminPage := func(handler http.Handler, path string, session *http.Cookie) *httptest.ResponseRecorder {
				request := httptest.NewRequest(http.MethodGet, path, nil)
				request.AddCookie(session)
				return exchange(t, handler, request, http.StatusOK)
			}
			session := signIn(handler)
			csrf := assertFormToken(t, adminPage(handler, "/admin", session), csrfCookie, false)
			fields := url.Values{"username": {username}, "password": {temporaryPassword}, "csrf": {csrf.Value}}
			exchange(t, handler, post("/admin/users", fields, csrf), http.StatusSeeOther)
			exchange(t, handler, post("/admin/users", fields, session), http.StatusForbidden)
			fields.Set("username", "")
			exchange(t, handler, post("/admin/users", fields, csrf, session), http.StatusBadRequest)
			fields.Set("username", "\xff")
			exchange(t, handler, post("/admin/users", fields, csrf, session), http.StatusBadRequest)
			fields.Set("username", username)
			fields.Set("password", "")
			exchange(t, handler, post("/admin/users", fields, csrf, session), http.StatusBadRequest)
			if names, err := storage.ListUsernames(t.Context()); err != nil || len(names) != 0 {
				t.Fatalf("rejected requests created users: %v, %v", names, err)
			}

			fields.Set("password", temporaryPassword)
			created := exchange(t, handler, post("/admin/users", fields, csrf, session), http.StatusSeeOther)
			body := adminPage(handler, created.Header().Get("Location"), session).Body.String()
			if !strings.Contains(body, "User account created.") || !strings.Contains(body, "<li>&lt;new-user&gt;</li>") {
				t.Fatal("creation confirmation or escaped username missing")
			}
			account, err := storage.AccountByUsername(t.Context(), username)
			if err != nil || account.ID == "" || account.Role != store.RoleUser || !account.MustChangePassword {
				t.Fatalf("unexpected stored user metadata: %v", err)
			}
			if valid, err := password.Verify(temporaryPassword, account.PasswordHash); !valid || err != nil {
				t.Fatalf("temporary password hash did not verify: %v", err)
			}
			if strings.Contains(body, temporaryPassword) || strings.Contains(body, account.PasswordHash) ||
				strings.Contains(logs.String(), temporaryPassword) || strings.Contains(logs.String(), account.PasswordHash) {
				t.Fatal("temporary credential exposed")
			}
			fields.Set("password", "replacement password")
			exchange(t, handler, post("/admin/users", fields, csrf, session), http.StatusConflict)
			fields.Set("username", admin)
			exchange(t, handler, post("/admin/users", fields, csrf, session), http.StatusConflict)
			unchanged, err := storage.AccountByUsername(t.Context(), username)
			if err != nil || unchanged != account {
				t.Fatalf("duplicate request changed the original account: %v", err)
			}
			if mode == "sqlite" {
				if err := storage.(*store.Store).Close(); err != nil {
					t.Fatal(err)
				}
				reopened := openTestStore(t, dir)
				defer reopened.Close()
				restarted := New(reopened, Bootstrap{}, false, logger)
				body := adminPage(restarted, "/admin", signIn(restarted)).Body.String()
				if !strings.Contains(body, "<li>&lt;new-user&gt;</li>") {
					t.Fatal("created username missing after restart")
				}
			}
		})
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
