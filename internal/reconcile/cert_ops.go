package reconcile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/stuinxo/dex/internal/cert"
	"github.com/stuinxo/dex/internal/state"
)

// ReloadCertConsumers reloads or restarts active TLS consumers (nginx, dex-xray, and optionally dex-daemon).
func ReloadCertConsumers(ctx context.Context, exec SystemExecutor, includeDaemon bool, stdout io.Writer) error {
	if exec == nil {
		return nil
	}
	initSys := exec.DetectInitSystem()
	var reloaded []string
	var errs []error
	if exec.ServiceIsActive(ctx, initSys, "nginx") {
		err := exec.ServiceReload(ctx, initSys, "nginx")
		if err != nil {
			if restartErr := exec.ServiceRestart(ctx, initSys, "nginx"); restartErr != nil {
				errs = append(errs, fmt.Errorf("nginx: %w", errors.Join(err, restartErr)))
			} else {
				reloaded = append(reloaded, "nginx")
			}
		} else {
			reloaded = append(reloaded, "nginx")
		}
	}
	for _, name := range []string{"dex-xray", "dex-daemon"} {
		if name == "dex-daemon" && !includeDaemon {
			continue
		}
		if !exec.ServiceIsActive(ctx, initSys, name) {
			continue
		}
		if err := exec.ServiceRestart(ctx, initSys, name); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		} else {
			reloaded = append(reloaded, name)
		}
	}
	if stdout != nil && len(reloaded) > 0 {
		fmt.Fprintf(stdout, "Reloaded TLS consumers: %s\n", strings.Join(reloaded, ", "))
	}
	return errors.Join(errs...)
}

var ErrCertReload = errors.New("certificate is ready but TLS consumer reload failed; retry 'dex cert reload'")

func runCertReload(ctx context.Context, exec SystemExecutor, includeDaemon bool, stdout io.Writer, reloadFn func(context.Context) error) error {
	var err error
	if reloadFn != nil {
		err = reloadFn(ctx)
	} else {
		err = ReloadCertConsumers(ctx, exec, includeDaemon, stdout)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCertReload, err)
	}
	return nil
}

// CleanupTProxyPolicyRoutes removes dex fwmark 0x9 policy routing rules and flushes table 220 across IPv4/IPv6.
func CleanupTProxyPolicyRoutes(ctx context.Context, exec SystemExecutor) {
	if exec == nil || !exec.HasCommand("ip") {
		return
	}
	mark := fmt.Sprintf("0x%x", state.TProxyMark)
	table := fmt.Sprintf("%d", state.TProxyRouteTable)
	for _, family := range []string{"-4", "-6"} {
		for i := 0; i < 4; i++ {
			if _, err := exec.RunCommand(ctx, nil, "ip", family, "rule", "del", "fwmark", mark, "table", table); err != nil {
				break
			}
		}
		_, _ = exec.RunCommand(ctx, nil, "ip", family, "route", "flush", "table", table)
	}
}

func firstNonEmptyCertStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// IssueACMEParams configures IssueACMEAndSync.
type IssueACMEParams struct {
	Mode          string
	Domain        string
	CFToken       string
	CFEmail       string
	Webroot       string
	AutoRenew     *bool
	ReloadCmd     string
	IncludeDaemon bool
	LogOut        io.Writer
	ReloadFn      func(context.Context) error // optional override invoked once instead of default ReloadCertConsumers
}

// ErrCertStateSync identifies a failure to read, update, or apply certificate state.
var ErrCertStateSync = errors.New("certificate state sync failed")

func loadCertSyncState(store *state.Store) (*state.State, error) {
	st, err := store.Load()
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: %w", ErrCertStateSync, err)
	}
	return st, nil
}

func syncCertState(
	ctx context.Context,
	store *state.Store,
	role string,
	exec SystemExecutor,
	applyOpts ApplyOptions,
	opName string,
	mutate func(*state.Store, *state.State),
) (bool, error) {
	var hadCustomExternal bool
	lerr := store.WithApplyLock(ctx, func(locked *state.Store) error {
		cur, loadErr := locked.Load()
		if errors.Is(loadErr, state.ErrNotFound) {
			return nil
		}
		if loadErr != nil {
			return fmt.Errorf("update state after %s: %w", opName, loadErr)
		}
		if locked.HasCustomExternalCert(cur) {
			hadCustomExternal = true
			if _, _, rerr := UpdateAndReconcile(ctx, locked, role, exec, applyOpts, func(dst *state.State) error {
				mutate(locked, dst)
				return nil
			}); rerr != nil {
				return fmt.Errorf("reconcile after cert %s: %w", opName, rerr)
			}
			return nil
		}
		if _, uerr := locked.Update(role, func(dst *state.State) error {
			mutate(locked, dst)
			return nil
		}); uerr != nil {
			return fmt.Errorf("update state after %s: %w", opName, uerr)
		}
		return nil
	})
	if lerr != nil {
		return false, fmt.Errorf("%w: %w", ErrCertStateSync, lerr)
	}
	return hadCustomExternal, nil
}

// IssueACMEAndSync issues an ACME certificate (Cloudflare DNS-01 or HTTP-01), atomically updates state
// and reconciles if transitioning away from an external cert path, then reloads active TLS consumers once.
func IssueACMEAndSync(
	ctx context.Context,
	store *state.Store,
	exec SystemExecutor,
	applyOpts ApplyOptions,
	runner cert.ACMERunner,
	p IssueACMEParams,
) (*cert.CertReport, string, error) {
	st, stErr := loadCertSyncState(store)
	if stErr != nil {
		return nil, "", stErr
	}
	dom := strings.TrimSpace(p.Domain)
	tok := strings.TrimSpace(p.CFToken)
	email := strings.TrimSpace(p.CFEmail)
	autoRenew := true
	if st != nil {
		if dom == "" {
			dom = firstNonEmptyCertStr(st.Cert.Domain, st.Server.Domain)
		}
		if tok == "" {
			tok = st.Cert.CFToken
		}
		if email == "" {
			email = st.Cert.CFEmail
		}
	}
	if p.AutoRenew != nil {
		autoRenew = *p.AutoRenew
	}

	mode := strings.ToLower(strings.TrimSpace(p.Mode))
	if mode == "" {
		mode = "cf"
	}
	cfg := cert.ACMEConfig{
		Domain:    dom,
		CFToken:   tok,
		CFEmail:   email,
		Webroot:   strings.TrimSpace(p.Webroot),
		ListenV6:  st != nil && st.System.EnableIPv6,
		AutoRenew: autoRenew,
		CertPath:  store.DefaultCert(),
		KeyPath:   store.DefaultKey(),
		ReloadCmd: p.ReloadCmd,
	}

	var (
		rep      *cert.CertReport
		certMode string
		err      error
	)
	switch mode {
	case "cf", "cloudflare", "dns":
		certMode = "acme_cf"
		rep, err = cert.IssueCloudflareACME(ctx, runner, cfg)
	case "http", "http-01":
		certMode = "acme_http"
		rep, err = cert.IssueHTTPACME(ctx, runner, cfg)
	default:
		return nil, "", fmt.Errorf("mode must be 'cf' or 'http' (got %q)", p.Mode)
	}
	if err != nil {
		return nil, "", err
	}

	if st != nil {
		if _, err := syncCertState(ctx, store, st.Role, exec, applyOpts, "issue", func(_ *state.Store, cur *state.State) {
			cur.Cert.UseACME(certMode, dom, autoRenew, tok, email)
		}); err != nil {
			return nil, "", err
		}
	}
	if err := runCertReload(ctx, exec, p.IncludeDaemon, p.LogOut, p.ReloadFn); err != nil {
		return nil, "", err
	}
	return rep, dom, nil
}

// ImportCertAndSync validates and installs external cert/key files into Store defaults, atomically updates state
// and reconciles if switching away from custom external paths, then reloads active TLS consumers once.
func ImportCertAndSync(
	ctx context.Context,
	store *state.Store,
	exec SystemExecutor,
	applyOpts ApplyOptions,
	srcCert, srcKey string,
	allowSelfSigned bool,
	includeDaemon bool,
	logOut io.Writer,
	reloadFn func(context.Context) error,
) (*cert.CertReport, bool, bool, error) {
	st, stErr := loadCertSyncState(store)
	if stErr != nil {
		return nil, false, false, stErr
	}
	var checkDomains []string
	if st != nil {
		if d := firstNonEmptyCertStr(st.Cert.Domain, st.Server.Domain); d != "" {
			checkDomains = append(checkDomains, d)
		}
	}
	rep, changed, err := cert.ImportPair(srcCert, srcKey, store.DefaultCert(), store.DefaultKey(), allowSelfSigned, checkDomains)
	if err != nil {
		return nil, false, false, err
	}

	pathsChanged := false
	if st != nil {
		var serr error
		pathsChanged, serr = syncCertState(ctx, store, st.Role, exec, applyOpts, "import", func(locked *state.Store, cur *state.State) {
			cur.Cert.UseImported(locked.DefaultCert(), locked.DefaultKey())
		})
		if serr != nil {
			return nil, false, false, serr
		}
	}
	if changed || pathsChanged {
		if err := runCertReload(ctx, exec, includeDaemon, logOut, reloadFn); err != nil {
			return nil, false, false, err
		}
	}
	return rep, changed, pathsChanged, nil
}

// SelfSignCertAndSync generates or ensures a self-signed certificate pair, atomically updates state to self_signed
// and reconciles if transitioning from a custom external cert path, then reloads active TLS consumers once.
func SelfSignCertAndSync(
	ctx context.Context,
	store *state.Store,
	exec SystemExecutor,
	applyOpts ApplyOptions,
	cn string,
	force bool,
	includeDaemon bool,
	logOut io.Writer,
	reloadFn func(context.Context) error,
) (*cert.CertReport, bool, bool, error) {
	st, stErr := loadCertSyncState(store)
	if stErr != nil {
		return nil, false, false, stErr
	}
	effectiveCN := firstNonEmptyCertStr(cn)
	if effectiveCN == "" && st != nil {
		effectiveCN = firstNonEmptyCertStr(st.Cert.Domain, st.Server.Domain)
	}
	if effectiveCN == "" {
		effectiveCN = "localhost"
	}

	certChanged := false
	if force {
		if err := cert.ForceSelfSigned(store.DefaultCert(), store.DefaultKey(), effectiveCN); err != nil {
			return nil, false, false, err
		}
		certChanged = true
	} else {
		prevCert, _ := os.ReadFile(store.DefaultCert())
		if err := cert.EnsureSelfSigned(store.DefaultCert(), store.DefaultKey(), effectiveCN); err != nil {
			return nil, false, false, err
		}
		afterCert, _ := os.ReadFile(store.DefaultCert())
		certChanged = !bytes.Equal(prevCert, afterCert)
	}

	hadCustomExternal := false
	if st != nil {
		var serr error
		hadCustomExternal, serr = syncCertState(ctx, store, st.Role, exec, applyOpts, "self-sign", func(_ *state.Store, cur *state.State) {
			cur.Cert.UseSelfSigned()
		})
		if serr != nil {
			return nil, false, false, serr
		}
	}
	if certChanged || hadCustomExternal {
		if err := runCertReload(ctx, exec, includeDaemon, logOut, reloadFn); err != nil {
			return nil, false, false, err
		}
	}
	cb, _ := os.ReadFile(store.DefaultCert())
	kb, _ := os.ReadFile(store.DefaultKey())
	rep, _ := cert.InspectPair(cb, kb)
	return rep, certChanged, hadCustomExternal, nil
}
