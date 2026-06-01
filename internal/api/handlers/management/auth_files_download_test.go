package management

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
)

func TestDownloadAuthFile_ReturnsFile(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	authDir := t.TempDir()
	fileName := "download-user.json"
	expected := []byte(`{"type":"codex"}`)
	if err := os.WriteFile(filepath.Join(authDir, fileName), expected, 0o600); err != nil {
		t.Fatalf("failed to write auth file: %v", err)
	}

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name="+url.QueryEscape(fileName), nil)
	h.DownloadAuthFile(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected download status %d, got %d with body %s", http.StatusOK, rec.Code, rec.Body.String())
	}
	if got := rec.Body.Bytes(); string(got) != string(expected) {
		t.Fatalf("unexpected download content: %q", string(got))
	}
}

func TestDownloadAuthFile_RejectsPathSeparators(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, nil)

	for _, name := range []string{
		"../external/secret.json",
		`..\\external\\secret.json`,
		"nested/secret.json",
		`nested\\secret.json`,
	} {
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Request = httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name="+url.QueryEscape(name), nil)
		h.DownloadAuthFile(ctx)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected %d for name %q, got %d with body %s", http.StatusBadRequest, name, rec.Code, rec.Body.String())
		}
	}
}

func TestExportAuthFilesByGroup_ReturnsZip(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	authDir := t.TempDir()
	files := map[string][]byte{
		"codex-free@example.com-free.json": []byte(`{"type":"codex","email":"free@example.com","plan_type":"free"}`),
		"codex-plus@example.com-plus.json": []byte(`{"type":"codex","email":"plus@example.com","plan_type":"plus"}`),
		"gemini-user@example.com.json":     []byte(`{"type":"gemini","email":"user@example.com"}`),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(authDir, name), data, 0o600); err != nil {
			t.Fatalf("failed to write auth file %s: %v", name, err)
		}
	}

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/export?group=plus", nil)
	h.ExportAuthFilesByGroup(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected export status %d, got %d with body %s", http.StatusOK, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/zip" {
		t.Fatalf("expected application/zip content type, got %q", got)
	}
	reader, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("failed to read exported zip: %v", err)
	}
	if len(reader.File) != 1 {
		t.Fatalf("expected 1 file in zip, got %d", len(reader.File))
	}
	if got := reader.File[0].Name; got != "codex-plus@example.com-plus.json" {
		t.Fatalf("expected plus auth file, got %q", got)
	}
	rc, err := reader.File[0].Open()
	if err != nil {
		t.Fatalf("failed to open zipped file: %v", err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("failed to read zipped file: %v", err)
	}
	if string(data) != string(files["codex-plus@example.com-plus.json"]) {
		t.Fatalf("unexpected zipped content: %q", string(data))
	}
}

func TestExportAuthFilesByGroup_UsesCodexUsagePlan(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	authDir := t.TempDir()
	fileName := "codex-plus@example.com.json"
	expected := []byte(`{"type":"codex","email":"plus@example.com","access_token":"token-plus","account_id":"acct-plus"}`)
	if err := os.WriteFile(filepath.Join(authDir, fileName), expected, 0o600); err != nil {
		t.Fatalf("failed to write auth file: %v", err)
	}

	usageServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer token-plus" {
			t.Errorf("expected Authorization header %q, got %q", "Bearer token-plus", got)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if got := r.Header.Get("Chatgpt-Account-Id"); got != "acct-plus" {
			t.Errorf("expected Chatgpt-Account-Id header %q, got %q", "acct-plus", got)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"plan_type":"plus"}`))
	}))
	defer usageServer.Close()
	oldCodexUsageURL := codexUsageURL
	codexUsageURL = usageServer.URL
	defer func() {
		codexUsageURL = oldCodexUsageURL
	}()

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/export?group=plus", nil)
	h.ExportAuthFilesByGroup(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected export status %d, got %d with body %s", http.StatusOK, rec.Code, rec.Body.String())
	}
	reader, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("failed to read exported zip: %v", err)
	}
	if len(reader.File) != 1 {
		t.Fatalf("expected 1 file in zip, got %d", len(reader.File))
	}
	if got := reader.File[0].Name; got != fileName {
		t.Fatalf("expected usage-classified auth file, got %q", got)
	}
}

func TestExportAuthFilesByGroup_RejectsInvalidGroup(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, nil)

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/export?group=team", nil)
	h.ExportAuthFilesByGroup(ctx)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected %d, got %d with body %s", http.StatusBadRequest, rec.Code, rec.Body.String())
	}
}
