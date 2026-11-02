// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package mockapi

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Two kinds of lock, both flock(2) so they hold across processes (Terraform's
// provider and pocctl) and across goroutines alike: flock is per open file, so
// two opens in one process still exclude each other.
//
//   - <data>.lock guards the file itself for the few microseconds of a
//     read-modify-write. Readers share it, writers take it exclusively, and
//     both wait for it.
//   - <data>.busy.<policy> marks a policy as being written. It is taken
//     without waiting: if it is held, the write fails with ErrConcurrentWrite,
//     which is how the real API treats concurrent writes to one policy.

func (c *Client) read(fn func(*state) error) error {
	unlock, err := lockFile(c.opts.DataFile+".lock", syscall.LOCK_SH)
	if err != nil {
		return err
	}
	defer unlock()
	s, err := load(c.opts.DataFile)
	if err != nil {
		return err
	}
	return fn(s)
}

// write runs fn on a freshly loaded state and saves only if fn succeeds, so a
// failed call (a rejected batch of moves, say) leaves the file untouched.
func (c *Client) write(policy string, fn func(*state) error) error {
	if !c.opts.AllowConcurrentWrites {
		release, err := lockFile(c.busyPath(policy), syscall.LOCK_EX|syscall.LOCK_NB)
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return fmt.Errorf("%w: policy %q", ErrConcurrentWrite, policy)
		}
		if err != nil {
			return err
		}
		defer release()
	}
	if c.opts.WriteDelay > 0 {
		time.Sleep(c.opts.WriteDelay)
	}

	unlock, err := lockFile(c.opts.DataFile+".lock", syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer unlock()
	s, err := load(c.opts.DataFile)
	if err != nil {
		return err
	}
	if err := fn(s); err != nil {
		return err
	}
	if p, ok := s.Policies[policy]; ok {
		p.renumber()
		if err := p.checkInvariants(); err != nil {
			return fmt.Errorf("mock API bug, refusing to save policy %q: %w", policy, err)
		}
	}
	return save(c.opts.DataFile, s)
}

func (c *Client) busyPath(policy string) string {
	sum := sha1.Sum([]byte(policy))
	return c.opts.DataFile + ".busy." + hex.EncodeToString(sum[:6])
}

func lockFile(path string, how int) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

func load(path string) (*state, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &state{Policies: map[string]*Policy{}}, nil
	}
	if err != nil {
		return nil, err
	}
	s := &state{}
	if err := json.Unmarshal(raw, s); err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if s.Policies == nil {
		s.Policies = map[string]*Policy{}
	}
	return s, nil
}

// Temp file plus rename, so a reader never sees a half-written file.
func save(path string, s *state) error {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// policy returns the named policy, or an empty one that is not stored.
func (s *state) policy(name string) *Policy {
	if p, ok := s.Policies[name]; ok {
		return p
	}
	return &Policy{Name: name, Items: []Item{}}
}

// writable returns the named policy, creating it on first write.
func (s *state) writable(name string) *Policy {
	p, ok := s.Policies[name]
	if !ok {
		p = &Policy{Name: name, Items: []Item{}}
		s.Policies[name] = p
	}
	return p
}
