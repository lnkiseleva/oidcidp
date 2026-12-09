package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"errors"
	"html/template"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"oidcidp/internal/config"
	"oidcidp/internal/password"
	"oidcidp/internal/store"
)

const (
	maxFormBytes  = 8 * 1024
	csrfCookie    = "oidcidp-csrf"
	sessionCookie = "oidcidp-session"
)

//go:embed templates/pages.html
var pageFiles embed.FS

var pages = template.Must(template.ParseFS(pageFiles, "templates/pages.html"))

type Bootstrap struct {
	Username     string
	PasswordHash string
}

// Storage provides the account and setup operations used by the web application.
type Storage interface {
	SetupComplete(context.Context) (bool, error)
	CreateInitialAdmin(ctx context.Context, username, passwordHash string) error
	AccountByUsername(context.Context, string) (store.Account, error)
	AdminByID(context.Context, string) (string, error)
	CreateUser(ctx context.Context, username, passwordHash string) error
	ListUsernames(context.Context) ([]string, error)
}

type application struct {
	storage       Storage
	logger        *slog.Logger
	bootstrap     Bootstrap
	secureCookies bool
	attempts      attempts
	hashSlots     chan struct{}
	sessions      sessions
}

func New(storage Storage, bootstrap Bootstrap, secureCookies bool, logger *slog.Logger) http.Handler {
	app := &application{
		storage:       storage,
		logger:        logger,
		bootstrap:     bootstrap,
		secureCookies: secureCookies,
		attempts:      attempts{perIP: make(map[string]int)},
		hashSlots:     make(chan struct{}, maxConcurrentHashes),
		sessions:      sessions{tokens: make(map[string]session)},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", app.home)
	mux.HandleFunc("GET /setup", app.setup)
	mux.HandleFunc("POST /setup", app.setup)
	mux.HandleFunc("GET /login", app.login)
	mux.HandleFunc("POST /login", app.login)
	mux.HandleFunc("GET /admin", app.admin)
	mux.HandleFunc("POST /admin/users", app.admin)

	protected := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		protected.ServeHTTP(w, r)
	})
}

func (app *application) home(w http.ResponseWriter, r *http.Request) {
	complete, err := app.storage.SetupComplete(r.Context())
	if err != nil {
		app.internalError(w, "read initial setup state")
		return
	}
	if complete {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/setup", http.StatusSeeOther)
}

func (app *application) setup(w http.ResponseWriter, r *http.Request) {
	complete, err := app.storage.SetupComplete(r.Context())
	if err != nil {
		app.internalError(w, "read initial setup state")
		return
	}
	if complete {
		http.Error(w, "Initial setup is complete.", http.StatusGone)
		return
	}
	if r.Method != http.MethodPost {
		app.renderForm(w, r, "setup", "Initial setup", "", http.StatusOK)
		return
	}
	if !app.parseForm(w, r) || !app.allowAttempt(w, r) {
		return
	}
	plain := r.PostForm.Get("password")
	if plain == "" || len(plain) > config.MaxPasswordBytes {
		app.renderForm(w, r, "setup", "Initial setup", "Incorrect initial password.", http.StatusUnauthorized)
		return
	}
	if !app.acquireHashSlot(w) {
		return
	}
	defer app.releaseHashSlot()
	valid, err := password.Verify(plain, app.bootstrap.PasswordHash)
	if err != nil {
		app.internalError(w, "verify initial password hash")
		return
	}
	if !valid {
		app.renderForm(w, r, "setup", "Initial setup", "Incorrect initial password.", http.StatusUnauthorized)
		return
	}
	if err := app.storage.CreateInitialAdmin(r.Context(), app.bootstrap.Username, app.bootstrap.PasswordHash); err != nil {
		if errors.Is(err, store.ErrSetupClosed) {
			http.Error(w, "Initial setup is complete.", http.StatusGone)
			return
		}
		app.internalError(w, "create initial administrator")
		return
	}
	app.logger.Info("initial administrator created")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (app *application) login(w http.ResponseWriter, r *http.Request) {
	complete, err := app.storage.SetupComplete(r.Context())
	if err != nil {
		app.internalError(w, "read initial setup state")
		return
	}
	if !complete {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		app.renderForm(w, r, "login", "Sign in", "", http.StatusOK)
		return
	}
	if !app.parseForm(w, r) || !app.allowAttempt(w, r) {
		return
	}
	username, plain := r.PostForm.Get("username"), r.PostForm.Get("password")
	if username == "" || len(username) > config.MaxUsernameBytes || plain == "" || len(plain) > config.MaxPasswordBytes {
		app.invalidLogin(w, r)
		return
	}
	if !app.acquireHashSlot(w) {
		return
	}
	defer app.releaseHashSlot()
	account, err := app.storage.AccountByUsername(r.Context(), username)
	if errors.Is(err, store.ErrAccountNotFound) {
		password.VerifyUnknown(plain)
		app.invalidLogin(w, r)
		return
	}
	if err != nil {
		app.internalError(w, "read login account")
		return
	}
	valid, err := password.Verify(plain, account.PasswordHash)
	if err != nil {
		app.internalError(w, "verify stored password hash")
		return
	}
	if !valid {
		app.invalidLogin(w, r)
		return
	}
	if account.Role != store.RoleAdmin {
		http.Error(w, "Administrator access required.", http.StatusForbidden)
		return
	}
	token, ok := app.sessions.create(account.ID, time.Now())
	if !ok {
		http.Error(w, "Session capacity reached.", http.StatusServiceUnavailable)
		return
	}
	app.setCookie(w, r, sessionCookie, token, int(sessionLifetime.Seconds()))
	app.logger.Info("administrator signed in")
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (app *application) admin(w http.ResponseWriter, r *http.Request) {
	token := app.readCookie(r, sessionCookie)
	accountID := app.sessions.accountID(token, time.Now())
	if accountID == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	username, err := app.storage.AdminByID(r.Context(), accountID)
	if errors.Is(err, store.ErrAccountNotFound) {
		http.Error(w, "Administrator access required.", http.StatusForbidden)
		return
	}
	if err != nil {
		app.internalError(w, "read administrator account")
		return
	}
	if r.Method == http.MethodPost {
		app.createUser(w, r, username)
		return
	}
	app.renderAdmin(w, r, username, "", r.URL.Query().Get("user-created") == "1", http.StatusOK)
}

func (app *application) createUser(w http.ResponseWriter, r *http.Request, adminUsername string) {
	if !app.parseForm(w, r) {
		return
	}
	username, plain := r.PostForm.Get("username"), r.PostForm.Get("password")
	if !validUserField(username, config.MaxUsernameBytes) {
		app.renderAdmin(w, r, adminUsername, "Enter a username of up to 256 bytes on a single line.", false, http.StatusBadRequest)
		return
	}
	if !validUserField(plain, config.MaxPasswordBytes) {
		app.renderAdmin(w, r, adminUsername, "Enter a temporary password of up to 1024 bytes on a single line.", false, http.StatusBadRequest)
		return
	}
	if !app.acquireHashSlot(w) {
		return
	}
	hash := password.Hash(plain)
	app.releaseHashSlot()
	if err := app.storage.CreateUser(r.Context(), username, hash); err != nil {
		if errors.Is(err, store.ErrUsernameTaken) {
			app.renderAdmin(w, r, adminUsername, "That username is already in use.", false, http.StatusConflict)
			return
		}
		app.internalError(w, "create user account")
		return
	}
	http.Redirect(w, r, "/admin?user-created=1", http.StatusSeeOther)
}

func validUserField(value string, maxBytes int) bool {
	return len(value) <= maxBytes && utf8.ValidString(value) &&
		strings.TrimSpace(value) != "" && !strings.ContainsAny(value, "\r\n\x00")
}

func (app *application) renderAdmin(w http.ResponseWriter, r *http.Request, username, message string, created bool, status int) {
	usernames, err := app.storage.ListUsernames(r.Context())
	if err != nil {
		app.internalError(w, "list user accounts")
		return
	}
	render(w, "admin", page{
		Title: "Administration", Username: username, Error: message,
		CSRF: app.formToken(w, r), Usernames: usernames, UserCreated: created,
	}, status)
}

func (app *application) parseForm(w http.ResponseWriter, r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		http.Error(w, "Unsupported form content type.", http.StatusUnsupportedMediaType)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			http.Error(w, "Form is too large.", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "Invalid form.", http.StatusBadRequest)
		}
		return false
	}
	token := app.readCookie(r, csrfCookie)
	submitted := r.PostForm.Get("csrf")
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(submitted)) != 1 {
		http.Error(w, "Invalid form token.", http.StatusForbidden)
		return false
	}
	return true
}

func (app *application) allowAttempt(w http.ResponseWriter, r *http.Request) bool {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !app.attempts.allow(ip, time.Now()) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "Too many attempts. Try again in a minute.", http.StatusTooManyRequests)
		return false
	}
	return true
}

func (app *application) acquireHashSlot(w http.ResponseWriter) bool {
	select {
	case app.hashSlots <- struct{}{}:
		return true
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Authentication is busy. Try again shortly.", http.StatusServiceUnavailable)
		return false
	}
}

func (app *application) releaseHashSlot() {
	<-app.hashSlots
}

func (app *application) invalidLogin(w http.ResponseWriter, r *http.Request) {
	app.renderForm(w, r, "login", "Sign in", "Invalid username or password.", http.StatusUnauthorized)
}

func (app *application) internalError(w http.ResponseWriter, operation string) {
	app.logger.Error("request failed", "operation", operation)
	http.Error(w, "Internal server error.", http.StatusInternalServerError)
}

func (app *application) cookieName(r *http.Request, name string) (string, bool) {
	secure := r.TLS != nil || app.secureCookies
	if secure {
		name = "__Host-" + name
	}
	return name, secure
}

func (app *application) readCookie(r *http.Request, name string) string {
	name, _ = app.cookieName(r, name)
	cookie, err := r.Cookie(name)
	if err == nil && validToken(cookie.Value) {
		return cookie.Value
	}
	return ""
}

func (app *application) setCookie(w http.ResponseWriter, r *http.Request, name, value string, maxAge int) {
	name, secure := app.cookieName(r, name)
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, MaxAge: maxAge, Path: "/",
		Secure: secure, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

type page struct {
	Title       string
	Error       string
	CSRF        string
	Username    string
	Usernames   []string
	UserCreated bool
}

func (app *application) renderForm(w http.ResponseWriter, r *http.Request, name, title, message string, status int) {
	render(w, name, page{Title: title, Error: message, CSRF: app.formToken(w, r)}, status)
}

func (app *application) formToken(w http.ResponseWriter, r *http.Request) string {
	token := app.readCookie(r, csrfCookie)
	if token == "" {
		token = newToken()
		app.setCookie(w, r, csrfCookie, token, 0)
	}
	return token
}

func render(w http.ResponseWriter, name string, data page, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = pages.ExecuteTemplate(w, name, data)
}
