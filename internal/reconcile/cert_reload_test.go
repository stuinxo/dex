package reconcile

import (
	"bytes"
	"context"
	"errors"
	"github.com/stuinxo/dex/internal/state"
	"os"
	"strings"
	"testing"
)

type reloadFailureExecutor struct {
	mockExecutor
	reloadErr     error
	restartErrors map[string]error
	attempts      []string
}

func (e *reloadFailureExecutor) ServiceReload(context.Context, string, string) error {
	return e.reloadErr
}
func (e *reloadFailureExecutor) ServiceRestart(_ context.Context, _ string, name string) error {
	e.attempts = append(e.attempts, name)
	return e.restartErrors[name]
}
func TestCertReloadReportsFailuresAndContinues(t *testing.T) {
	reloadErr := errors.New("nginx reload failed")
	restartErr := errors.New("nginx restart failed")
	xrayErr := errors.New("xray restart failed")
	exec := &reloadFailureExecutor{reloadErr: reloadErr, restartErrors: map[string]error{"nginx": restartErr, "dex-xray": xrayErr}}
	var output bytes.Buffer
	err := ReloadCertConsumers(context.Background(), exec, true, &output)
	for _, want := range []error{reloadErr, restartErr, xrayErr} {
		if !errors.Is(err, want) {
			t.Fatalf("lost consumer failure: %v", err)
		}
	}
	if strings.Join(exec.attempts, ",") != "nginx,dex-xray,dex-daemon" {
		t.Fatalf("did not try remaining consumers: %v", exec.attempts)
	}
	if output.String() != "Reloaded TLS consumers: dex-daemon\n" {
		t.Fatalf("failed consumer reported as reloaded: %s", output.String())
	}
}
func TestCertReloadSuccessfulRestartRecoversReloadFailure(t *testing.T) {
	exec := &reloadFailureExecutor{reloadErr: errors.New("reload unsupported")}
	if err := ReloadCertConsumers(context.Background(), exec, false, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Join(exec.attempts, ",") != "nginx,dex-xray" {
		t.Fatalf("unexpected restart plan: %v", exec.attempts)
	}
}
func TestSelfSignPropagatesReloadFailureAfterInstallation(t *testing.T) {
	store := state.NewStore(t.TempDir())
	if err := store.Save(state.NewDefaultState(state.RoleClient)); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("consumer failure")
	calls := 0
	_, _, _, err := SelfSignCertAndSync(context.Background(), store, &mockExecutor{}, ApplyOptions{}, "example.test", true, false, nil, func(context.Context) error { calls++; return failure })
	if !errors.Is(err, ErrCertReload) || !errors.Is(err, failure) || calls != 1 {
		t.Fatalf("reload failure not propagated once: %v calls=%d", err, calls)
	}
	if _, err := os.Stat(store.DefaultCert()); err != nil {
		t.Fatal("installed certificate missing")
	}
}
