package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
)

func withOAuthSessionStore(t *testing.T, store oauthStateStore) {
	t.Helper()
	oldStore := oauthSessions
	oauthSessions = store
	t.Cleanup(func() {
		oauthSessions = oldStore
	})
}

func TestPostOAuthCallbackCreatesMissingAuthDir(t *testing.T) {
	gin.SetMode(gin.TestMode)

	withOAuthSessionStore(t, newOAuthSessionStore(time.Minute))

	authDir := filepath.Join(t.TempDir(), "missing-auth")
	state := "test-antigravity-state"
	RegisterOAuthSession(state, "antigravity")
	defer CompleteOAuthSession(state)

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
	router := gin.New()
	router.POST("/v0/management/oauth-callback", h.PostOAuthCallback)

	body := `{"provider":"antigravity","redirect_url":"http://localhost:59788/oauth-callback?state=test-antigravity-state&code=test-code"}`
	req := httptest.NewRequest(http.MethodPost, "/v0/management/oauth-callback", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d with body %s", http.StatusOK, w.Code, w.Body.String())
	}

	callbackPath := filepath.Join(authDir, ".oauth-antigravity-"+state+".oauth")
	data, errRead := os.ReadFile(callbackPath)
	if errRead != nil {
		t.Fatalf("expected callback file to be written: %v", errRead)
	}

	var payload oauthCallbackFilePayload
	if errUnmarshal := json.Unmarshal(data, &payload); errUnmarshal != nil {
		t.Fatalf("failed to decode callback payload: %v", errUnmarshal)
	}
	if payload.State != state || payload.Code != "test-code" || payload.Error != "" {
		t.Fatalf("unexpected callback payload: %+v", payload)
	}
}

func TestPostOAuthCallbackKeepsConcurrentProviderSessionPending(t *testing.T) {
	gin.SetMode(gin.TestMode)

	withOAuthSessionStore(t, newOAuthSessionStore(time.Minute))

	authDir := filepath.Join(t.TempDir(), "auth")
	completedState := "xai-completed-state"
	pendingState := "xai-pending-state"
	RegisterOAuthSession(completedState, "xai")
	RegisterOAuthSession(pendingState, "xai")

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
	router := gin.New()
	router.POST("/v0/management/oauth-callback", h.PostOAuthCallback)

	body := `{"provider":"xai","state":"xai-completed-state","code":"test-code"}`
	req := httptest.NewRequest(http.MethodPost, "/v0/management/oauth-callback", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d with body %s", http.StatusOK, w.Code, w.Body.String())
	}
	if !IsOAuthSessionPending(pendingState, "xai") {
		t.Fatalf("expected same-provider session %q to remain pending", pendingState)
	}
	if _, errRead := os.ReadFile(filepath.Join(authDir, ".oauth-xai-"+completedState+".oauth")); errRead != nil {
		t.Fatalf("expected completed callback file to be written: %v", errRead)
	}
	if _, errRead := os.ReadFile(filepath.Join(authDir, ".oauth-xai-"+pendingState+".oauth")); !os.IsNotExist(errRead) {
		t.Fatalf("expected pending callback file to be absent, got err %v", errRead)
	}
}

func TestBeginOAuthSessionAllowsSingleConsumer(t *testing.T) {
	withOAuthSessionStore(t, newOAuthSessionStore(time.Minute))

	state := "codex-processing-state"
	RegisterOAuthSessionContext(oauthSession{
		State:        state,
		Provider:     "codex",
		CodeVerifier: "verifier",
	})

	session, errBegin := BeginOAuthSession(state, "codex")
	if errBegin != nil {
		t.Fatalf("expected first begin to succeed: %v", errBegin)
	}
	if session.State != state || session.Provider != "codex" {
		t.Fatalf("unexpected session from begin: %+v", session)
	}
	if IsOAuthSessionPending(state, "codex") {
		t.Fatalf("expected processing session to stop reporting as pending")
	}
	if _, errBegin = BeginOAuthSession(state, "codex"); errBegin != errOAuthSessionNotPending {
		t.Fatalf("expected second begin to fail with %v, got %v", errOAuthSessionNotPending, errBegin)
	}
}

func TestPostOAuthCallbackCodexProcessesStateOnlyOnce(t *testing.T) {
	gin.SetMode(gin.TestMode)

	withOAuthSessionStore(t, newOAuthSessionStore(time.Minute))

	originalExchange := codexOAuthCallbackExchange
	exchangeCalls := 0
	codexOAuthCallbackExchange = func(_ context.Context, _ *Handler, session oauthSession, code string) (string, error) {
		exchangeCalls++
		if session.State != "codex-direct-state" {
			t.Fatalf("unexpected session state %q", session.State)
		}
		if code != "direct-code" {
			t.Fatalf("unexpected code %q", code)
		}
		return "codex-test.json", nil
	}
	t.Cleanup(func() {
		codexOAuthCallbackExchange = originalExchange
	})

	RegisterOAuthSessionContext(oauthSession{
		State:        "codex-direct-state",
		Provider:     "codex",
		CodeVerifier: "verifier",
		RedirectURI:  "http://localhost:1455/codex/callback",
	})

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, nil)
	router := gin.New()
	router.POST("/v0/management/oauth-callback", h.PostOAuthCallback)

	body := `{"provider":"codex","state":"codex-direct-state","code":"direct-code"}`
	req := httptest.NewRequest(http.MethodPost, "/v0/management/oauth-callback", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected first callback status %d, got %d with body %s", http.StatusOK, w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/v0/management/oauth-callback", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected duplicate callback status %d, got %d with body %s", http.StatusBadRequest, w.Code, w.Body.String())
	}
	if exchangeCalls != 1 {
		t.Fatalf("expected codex exchange to be called once, got %d", exchangeCalls)
	}
}

func TestWriteOAuthCallbackFileForPendingSessionCreatesMissingAuthDirForCallbackProviders(t *testing.T) {
	withOAuthSessionStore(t, newOAuthSessionStore(time.Minute))

	providers := []string{"anthropic", "codex", "gemini", "antigravity", "xai"}
	for _, provider := range providers {
		t.Run(provider, func(t *testing.T) {
			authDir := filepath.Join(t.TempDir(), "missing-auth")
			state := provider + "-state"
			RegisterOAuthSession(state, provider)
			defer CompleteOAuthSession(state)

			path, errWrite := WriteOAuthCallbackFileForPendingSession(authDir, provider, state, "code-"+provider, "")
			if errWrite != nil {
				t.Fatalf("expected callback file write to succeed: %v", errWrite)
			}

			data, errRead := os.ReadFile(path)
			if errRead != nil {
				t.Fatalf("expected callback file to be written: %v", errRead)
			}

			var payload oauthCallbackFilePayload
			if errUnmarshal := json.Unmarshal(data, &payload); errUnmarshal != nil {
				t.Fatalf("failed to decode callback payload: %v", errUnmarshal)
			}
			if payload.State != state || payload.Code != "code-"+provider || payload.Error != "" {
				t.Fatalf("unexpected callback payload: %+v", payload)
			}
		})
	}
}
