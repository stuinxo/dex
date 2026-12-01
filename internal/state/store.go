package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/stuinxo/dex/internal/fsutil"
)

var ErrNotFound = errors.New("state file not found")

// Store manages atomic, flock-serialized persistence for /etc/dex/state.json.
type Store struct {
	applyLocked     bool
	Dir             string
	OnApplyLockWait func() // optional callback invoked once if WithApplyLock waits >= 1s
}

// NewStore returns a Store rooted at stateDir (defaults to /etc/dex if empty).
func NewStore(stateDir string) *Store {
	if stateDir == "" {
		stateDir = "/etc/dex"
	}
	return &Store{Dir: stateDir}
}

func (s *Store) StatePath() string     { return filepath.Join(s.Dir, "state.json") }
func (s *Store) BackupPath() string    { return filepath.Join(s.Dir, "state.json.bak") }
func (s *Store) TxnPath() string       { return filepath.Join(s.Dir, "state.json.txn") }
func (s *Store) EmptyTxnPath() string  { return filepath.Join(s.Dir, "state.json.txn.empty") }
func (s *Store) LockPath() string      { return filepath.Join(s.Dir, "state.lock") }
func (s *Store) ApplyLockPath() string { return filepath.Join(s.Dir, "apply.lock") }

// WithApplyLock serializes full UpdateAndReconcile / Reconcile transactions across processes
// and goroutines. Lock ordering invariant: apply.lock is strictly outer to state.lock.
// The callback must use the supplied Store for synchronous writes and must not retain it
// or start asynchronous work using it beyond the callback lifetime.
func (s *Store) WithApplyLock(ctx context.Context, fn func(*Store) error) error {
	if s.applyLocked {
		return fn(s)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.ensureDir(); err != nil {
		return err
	}
	lockFile, err := os.OpenFile(s.ApplyLockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open apply lock file: %w", err)
	}
	defer lockFile.Close()

	waitStarted := time.Now()
	warned := false
	for {
		err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("apply flock: %w", err)
		}
		if !warned && time.Since(waitStarted) >= time.Second {
			warned = true
			if s.OnApplyLockWait != nil {
				s.OnApplyLockWait()
			} else {
				fmt.Fprintln(os.Stderr, "waiting for another dex apply...")
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	defer func() { _ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) }()

	locked := *s
	locked.applyLocked = true
	return fn(&locked)
}
func (s *Store) GeneratedDir() string { return filepath.Join(s.Dir, "generated") }
func (s *Store) ManifestPath() string { return filepath.Join(s.Dir, "generated", "manifest.json") }
func (s *Store) CertDir() string      { return filepath.Join(s.Dir, "ssl") }
func (s *Store) DefaultCert() string  { return filepath.Join(s.Dir, "ssl", "dex.cer") }
func (s *Store) DefaultKey() string   { return filepath.Join(s.Dir, "ssl", "dex.key") }

// ActiveCertPaths resolves the configured imported pair or the store-managed pair.
// A partial imported pair falls back as a unit to avoid mixing certificate sources.
func (s *Store) ActiveCertPaths(st *State) (string, string) {
	if st != nil && st.Cert.Mode == "imported" && st.Cert.CertFile != "" && st.Cert.KeyFile != "" {
		return st.Cert.CertFile, st.Cert.KeyFile
	}
	return s.DefaultCert(), s.DefaultKey()
}

// HasCustomExternalCert reports whether st resolves via ActiveCertPaths to an external imported
// certificate/key pair outside store.DefaultCert() / store.DefaultKey().
func (s *Store) HasCustomExternalCert(st *State) bool {
	if st == nil || s == nil {
		return false
	}
	certPath, keyPath := s.ActiveCertPaths(st)
	return certPath != s.DefaultCert() || keyPath != s.DefaultKey()
}

func (s *Store) ensureDir() error {
	return os.MkdirAll(s.Dir, 0o755)
}

func (s *Store) withLock(exclusive bool, fn func() error) error {
	if err := s.ensureDir(); err != nil {
		return err
	}
	lockFile, err := os.OpenFile(s.LockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open lock file: %w", err)
	}
	defer lockFile.Close()

	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(lockFile.Fd()), mode); err != nil {
		return fmt.Errorf("flock: %w", err)
	}
	defer func() { _ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) }()

	return fn()
}

func readValidStateFile(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	if st.Role == "" {
		return nil, errors.New("state missing role")
	}
	st.Normalize()
	return &st, nil
}

func (s *Store) loadUnlocked() (*State, error) {
	st, err := readValidStateFile(s.StatePath())
	if err == nil {
		return st, nil
	}
	primaryNotExist := os.IsNotExist(err)
	bak, bakErr := readValidStateFile(s.BackupPath())
	if bakErr == nil {
		return bak, nil
	}
	if primaryNotExist && os.IsNotExist(bakErr) {
		return nil, ErrNotFound
	}
	return nil, fmt.Errorf("load state failed (primary=%v, backup=%v)", err, bakErr)
}

// Load reads and validates state.json under a shared flock, falling back to state.json.bak if primary is corrupted.
func (s *Store) Load() (*State, error) {
	var st *State
	err := s.withLock(false, func() error {
		var lerr error
		st, lerr = s.loadUnlocked()
		return lerr
	})
	return st, err
}

// LoadOrDefault loads existing state or returns NewDefaultState(role) when no state file exists yet.
func (s *Store) LoadOrDefault(role string) (*State, error) {
	st, err := s.Load()
	if errors.Is(err, ErrNotFound) {
		return NewDefaultState(role), nil
	}
	return st, err
}

func (s *Store) saveUnlocked(st *State) error {
	if st != nil {
		st.Normalize()
	}
	if err := st.Validate(); err != nil {
		return fmt.Errorf("validate state: %w", err)
	}
	// Preserve existing valid primary state in .bak before atomic replacement.
	if prev, err := readValidStateFile(s.StatePath()); err == nil && prev != nil {
		if err := fsutil.WriteJSONAtomic(s.BackupPath(), prev, 0o600); err != nil {
			return fmt.Errorf("write backup: %w", err)
		}
	}
	return fsutil.WriteJSONAtomic(s.StatePath(), st, 0o600)
}

// Save serializes with apply, then validates and atomically writes st to state.json.
func (s *Store) Save(st *State) error {
	return s.WithApplyLock(context.Background(), func(locked *Store) error {
		return locked.withLock(true, func() error {
			return locked.saveUnlocked(st)
		})
	})
}

// Update serializes with apply, then atomically loads (or creates default if missing), applies mutator, validates, backs up, and writes state.json.
func (s *Store) Update(defaultRole string, mutator func(*State) error) (*State, error) {
	var updated *State
	err := s.WithApplyLock(context.Background(), func(locked *Store) error {
		return locked.withLock(true, func() error {
			cur, err := locked.loadUnlocked()
			if errors.Is(err, ErrNotFound) {
				cur = NewDefaultState(defaultRole)
			} else if err != nil {
				return err
			}
			if err := mutator(cur); err != nil {
				return err
			}
			if err := locked.saveUnlocked(cur); err != nil {
				return err
			}
			updated = cur
			return nil
		})
	})
	return updated, err
}

// BeginTxn snapshots the current valid state.json to state.json.txn,
// or creates state.json.txn.empty when no state.json exists yet.
func (s *Store) BeginTxn() error {
	return s.withLock(true, func() error {
		cur, err := s.loadUnlocked()
		if errors.Is(err, ErrNotFound) {
			_ = os.Remove(s.TxnPath())
			return fsutil.WriteFileAtomic(s.EmptyTxnPath(), []byte("empty\n"), 0o600)
		}
		if err != nil {
			return err
		}
		_ = os.Remove(s.EmptyTxnPath())
		return fsutil.WriteJSONAtomic(s.TxnPath(), cur, 0o600)
	})
}

// CommitTxn removes the transaction snapshot after successful apply.
func (s *Store) CommitTxn() error {
	return s.withLock(true, func() error {
		for _, p := range []string{s.TxnPath(), s.EmptyTxnPath()} {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return nil
	})
}

// RollbackTxn restores both state.json.bak and state.json from state.json.txn if it exists,
// or removes state.json/state.json.bak if state.json.txn.empty was recorded.
func (s *Store) RollbackTxn() (*State, error) {
	return s.rollbackTxn(true)
}

// RollbackPrimaryTxn restores the primary snapshot without replacing the previous backup.
func (s *Store) RollbackPrimaryTxn() (*State, error) {
	return s.rollbackTxn(false)
}

func (s *Store) rollbackTxn(restoreBackup bool) (*State, error) {
	var restored *State
	err := s.withLock(true, func() error {
		if _, statErr := os.Stat(s.EmptyTxnPath()); statErr == nil {
			paths := []string{s.StatePath()}
			if restoreBackup {
				paths = append(paths, s.BackupPath())
			}
			for _, p := range append(paths, s.EmptyTxnPath(), s.TxnPath()) {
				if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
					return err
				}
			}
			return nil
		} else if !os.IsNotExist(statErr) {
			return statErr
		}
		txn, err := readValidStateFile(s.TxnPath())
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		// Restore backup first so a crash or primary-corrupt fallback cannot resurrect
		// a rejected intermediate state recorded during the failed transaction.
		if restoreBackup {
			if err := fsutil.WriteJSONAtomic(s.BackupPath(), txn, 0o600); err != nil {
				return fmt.Errorf("restore backup: %w", err)
			}
		}
		if err := fsutil.WriteJSONAtomic(s.StatePath(), txn, 0o600); err != nil {
			return err
		}
		_ = os.Remove(s.TxnPath())
		restored = txn
		return nil
	})
	return restored, err
}
