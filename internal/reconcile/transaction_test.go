package reconcile

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stuinxo/dex/internal/cert"
	"github.com/stuinxo/dex/internal/state"
)

func TestMutationReportsRollbackFailure(t *testing.T) {
	store := state.NewStore(t.TempDir())
	if err := store.Save(state.NewDefaultState(state.RoleClient)); err != nil {
		t.Fatal(err)
	}
	rejected := errors.New("mutation rejected")
	_, _, err := UpdateAndReconcile(context.Background(), store, state.RoleClient, &mockExecutor{}, ApplyOptions{}, func(*state.State) error {
		if err := os.WriteFile(store.TxnPath(), []byte("invalid snapshot"), 0o600); err != nil {
			t.Fatal(err)
		}
		return rejected
	})
	if !errors.Is(err, rejected) {
		t.Fatalf("lost mutation error: %v", err)
	}
	if !strings.Contains(err.Error(), "rollback state") {
		t.Fatalf("rollback failure was hidden: %v", err)
	}
}

func TestStandaloneApplyReportsRollbackFailure(t *testing.T) {
	root := t.TempDir()
	store := state.NewStore(root + "/state")
	if err := store.Save(state.NewDefaultState(state.RoleClient)); err != nil {
		t.Fatal(err)
	}
	exec := &mockExecutor{failHealthSvc: "dex-xray"}
	exec.onServiceStart = func(string) {
		if err := os.WriteFile(store.TxnPath(), []byte("invalid snapshot"), 0o600); err != nil {
			t.Error(err)
		}
	}
	_, err := Reconcile(context.Background(), store, exec, ApplyOptions{RootPrefix: root})
	if err == nil || !strings.Contains(err.Error(), "failed health check") || !strings.Contains(err.Error(), "rollback state") {
		t.Fatalf("expected activation and rollback errors, got %v", err)
	}
}

func TestPreWriteMutationFailurePreservesPreviousBackup(t *testing.T) {
	store := state.NewStore(t.TempDir())
	s0 := state.NewDefaultState(state.RoleClient)
	s0.System.Hostname = "host-v0"
	if err := store.Save(s0); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(state.RoleClient, func(cur *state.State) error {
		cur.System.Hostname = "host-v1"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	backupBefore, err := os.ReadFile(store.BackupPath())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Mutator error before write preserves S0 in state.json.bak.
	wantErr := errors.New("not found")
	if _, _, err := UpdateAndReconcile(context.Background(), store, state.RoleClient, &mockExecutor{}, ApplyOptions{}, func(*state.State) error {
		return wantErr
	}); !errors.Is(err, wantErr) {
		t.Fatalf("expected %v, got %v", wantErr, err)
	}
	backupAfterMutErr, err := os.ReadFile(store.BackupPath())
	if err != nil || !bytes.Equal(backupAfterMutErr, backupBefore) {
		t.Fatalf("mutator error overwrote state.json.bak: err=%v", err)
	}

	// 2. State.Validate() failure before write also preserves S0 in state.json.bak.
	if _, _, err := UpdateAndReconcile(context.Background(), store, state.RoleClient, &mockExecutor{}, ApplyOptions{}, func(cur *state.State) error {
		cur.Role = "invalid-role"
		return nil
	}); err == nil {
		t.Fatal("expected validation failure")
	}
	backupAfterValErr, err := os.ReadFile(store.BackupPath())
	if err != nil || !bytes.Equal(backupAfterValErr, backupBefore) {
		t.Fatalf("validation error overwrote state.json.bak: err=%v", err)
	}
}

func TestCertSyncStateErrorsAndExternalCertAtomicRollback(t *testing.T) {
	// 1. Corrupt state fails IssueACMEAndSync and SelfSignCertAndSync with ErrCertStateSync before issuing.
	corruptDir := t.TempDir()
	corruptStore := state.NewStore(corruptDir)
	if err := os.WriteFile(corruptStore.StatePath(), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := IssueACMEAndSync(context.Background(), corruptStore, &mockExecutor{}, ApplyOptions{}, nil, IssueACMEParams{
		Mode: "cf", Domain: "example.test", CFToken: "tok",
	}); !errors.Is(err, ErrCertStateSync) {
		t.Fatalf("expected IssueACMEAndSync ErrCertStateSync on corrupt state, got %v", err)
	}
	if _, _, _, err := SelfSignCertAndSync(context.Background(), corruptStore, &mockExecutor{}, ApplyOptions{}, "example.test", true, false, nil, nil); !errors.Is(err, ErrCertStateSync) {
		t.Fatalf("expected SelfSignCertAndSync ErrCertStateSync on corrupt state, got %v", err)
	}

	// 2. Reconcile failure during external-cert transition rolls state back so retry still reconciles nginx.
	root := t.TempDir()
	store := state.NewStore(filepath.Join(root, "etc", "dex"))
	extDir := t.TempDir()
	extCert, extKey := filepath.Join(extDir, "ext.cer"), filepath.Join(extDir, "ext.key")
	if err := cert.ForceSelfSigned(extCert, extKey, "ext.example.test"); err != nil {
		t.Fatal(err)
	}
	impCert, impKey := filepath.Join(extDir, "imp.cer"), filepath.Join(extDir, "imp.key")
	if err := cert.ForceSelfSigned(impCert, impKey, "ext.example.test"); err != nil {
		t.Fatal(err)
	}

	st := state.NewDefaultState(state.RoleServer)
	st.Server.Domain = "ext.example.test"
	st.Server.TLSMode = "nginx"
	st.Server.UUIDs = []string{"11111111-1111-4111-8111-111111111111"}
	st.Cert.UseImported(extCert, extKey)
	if err := store.Save(st); err != nil {
		t.Fatal(err)
	}
	exec := &mockExecutor{}
	opts := ApplyOptions{RootPrefix: root}
	if _, err := Reconcile(context.Background(), store, exec, opts); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}

	nginxDisk := filepath.Join(root, "etc", "nginx", "conf.d", "dex-server.conf")
	origNginx, err := os.ReadFile(nginxDisk)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nginxDisk, append(origNginx, []byte("# manual drift\n")...), 0o644); err != nil {
		t.Fatal(err)
	}

	_, _, _, err = ImportCertAndSync(context.Background(), store, exec, opts, impCert, impKey, true, false, nil, func(context.Context) error { return nil })
	if !errors.Is(err, ErrCertStateSync) || !errors.Is(err, ErrManualModificationDetected) {
		t.Fatalf("expected wrapped ErrCertStateSync + ErrManualModificationDetected, got %v", err)
	}
	rolledBack, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !store.HasCustomExternalCert(rolledBack) {
		t.Fatalf("expected external cert paths preserved after failed reconcile, got %+v", rolledBack.Cert)
	}

	// Restore clean file and retry: retry must still detect custom external cert and reconcile nginx.
	if err := os.WriteFile(nginxDisk, origNginx, 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, pathsChanged, err := ImportCertAndSync(context.Background(), store, exec, opts, impCert, impKey, true, false, nil, func(context.Context) error { return nil })
	if err != nil {
		t.Fatalf("retry ImportCertAndSync failed: %v", err)
	}
	if !pathsChanged {
		t.Fatal("expected pathsChanged=true on retry after rollback")
	}
	updatedNginx, err := os.ReadFile(nginxDisk)
	if err != nil || !strings.Contains(string(updatedNginx), store.DefaultCert()) {
		t.Fatalf("expected nginx reconciled to %q on retry, err=%v", store.DefaultCert(), err)
	}
}
