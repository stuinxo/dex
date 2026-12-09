package cli

import (
	"bytes"
	"github.com/stuinxo/dex/internal/state"
	"testing"
)

func TestCertReloadFailureReturnsNonzero(t *testing.T) {
	exec := &fakeOpsExec{activeSvcs: map[string]bool{"nginx": true, "dex-xray": true, "dex-daemon": true}, failRestartSvc: "dex-xray"}
	var out, stderr bytes.Buffer
	if code := cmdCert(state.NewStore(t.TempDir()), exec, []string{"reload"}, &out, &stderr); code != 1 {
		t.Fatalf("restart failure returned code %d", code)
	}
	if stderr.Len() == 0 {
		t.Fatal("reload failure was not reported")
	}
}
