package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/stuinxo/dex/internal/cert"
	"github.com/stuinxo/dex/internal/state"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type countingStatusExecutor struct {
	stubExec
	active bool
	calls  map[string]int
}

func (e *countingStatusExecutor) ServiceIsActive(_ context.Context, _ string, name string) bool {
	e.calls[name]++
	return e.active
}
func TestStatusChecksEachServiceOncePerRequest(t *testing.T) {
	srv, store, _ := setupTestWeb(t, false)
	if err := store.Save(state.NewDefaultState(state.RoleRelay)); err != nil {
		t.Fatal(err)
	}
	exec := &countingStatusExecutor{active: true, calls: map[string]int{}}
	srv.Exec = exec
	first := httptest.NewRecorder()
	srv.handleStatus(first, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil), nil)
	if first.Code != 200 {
		t.Fatalf("status failed: %d", first.Code)
	}
	for name, count := range exec.calls {
		if count != 1 {
			t.Fatalf("%s queried %d times", name, count)
		}
	}
	exec.active = false
	second := httptest.NewRecorder()
	srv.handleStatus(second, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil), nil)
	for name, count := range exec.calls {
		if count != 2 {
			t.Fatalf("%s reused stale status: %d", name, count)
		}
	}
	var response struct {
		Services map[string]bool `json:"services"`
	}
	if err := json.Unmarshal(second.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	for name, active := range response.Services {
		if active {
			t.Fatalf("stale active service %s", name)
		}
	}
}
func TestCertImportReloadFailureIsServerError(t *testing.T) {
	srv, store, _ := setupTestWeb(t, false)
	dir := t.TempDir()
	certificate, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := cert.ForceSelfSigned(certificate, key, "import.example.test"); err != nil {
		t.Fatal(err)
	}
	cb, _ := os.ReadFile(certificate)
	kb, _ := os.ReadFile(key)
	body, err := json.Marshal(map[string]any{"cert_pem": string(cb), "key_pem": string(kb), "allow_self_signed": true})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	srv.ReloadCertFn = func(context.Context) error { calls++; return errors.New("consumer failed") }
	response := httptest.NewRecorder()
	srv.handleCertImport(response, httptest.NewRequest(http.MethodPost, "/api/v1/cert/import", bytes.NewReader(body)), nil)
	if response.Code != 500 || calls != 1 || !strings.Contains(response.Body.String(), "TLS consumer reload failed") {
		t.Fatalf("reload result status=%d calls=%d", response.Code, calls)
	}
	if _, err := os.Stat(store.DefaultCert()); err != nil {
		t.Fatal("certificate installation was lost")
	}
}
