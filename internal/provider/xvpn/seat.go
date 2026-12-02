package xvpn

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// A SEAT is a session opened once by a person with
// scripts/xvpn-seat-login.sh and stored as the account field `session`:
// the base64 of a gzipped tar of the client's state directory, without
// the large files the client fetches again. The provider puts it back
// when the client holds no session, so a pod signs in with nothing a
// person has to type. One seat is one of the account's devices and
// serves one pod.

const (
	// FieldSession is the account field holding a seat.
	FieldSession = "session"

	service = "xvpn.service"

	// A seat is about 100 kB; anything far larger is not one.
	maxSeatBytes = 8 << 20
)

// stateDir is where the client keeps its session, whatever its working
// directory.
var stateDir = "/usr/local/var"

// ErrSeatRefused is returned by Login when the stored session does not
// sign the client in: it was signed out or unlinked at the vendor.
var ErrSeatRefused = errors.New("xvpn: the stored session does not sign the client in (signed out or unlinked at the vendor): open the seat again")

// decodeSeat reads the base64 of the archive, line breaks allowed.
func decodeSeat(encoded string) ([]byte, error) {
	encoded = strings.Join(strings.Fields(encoded), "")
	if encoded == "" {
		return nil, errors.New("empty")
	}
	b, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("not base64")
	}
	return b, nil
}

// unpackSeat replaces the content of dir with the archive's directories
// and regular files. Nothing is written outside dir.
func unpackSeat(archive []byte, dir string) error {
	zr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("not a gzip archive: %w", err)
	}
	type file struct {
		path string
		data []byte
	}
	var (
		dirs  []string
		files []file
		total int64
	)
	// Read it whole first: a broken archive leaves the directory as it was.
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("not a tar archive: %w", err)
		}
		rel := filepath.Clean(h.Name)
		if rel == "." {
			continue
		}
		if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("entry %q leaves the directory", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			dirs = append(dirs, rel)
		case tar.TypeReg:
			if total += h.Size; total > maxSeatBytes {
				return errors.New("too large to be a seat")
			}
			data, err := io.ReadAll(tr)
			if err != nil {
				return fmt.Errorf("entry %q: %w", h.Name, err)
			}
			files = append(files, file{rel, data})
		default:
			return fmt.Errorf("entry %q is neither a file nor a directory", h.Name)
		}
	}
	if len(files) == 0 {
		return errors.New("holds no file")
	}
	old, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, e := range old {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return err
		}
	}
	for _, f := range files {
		p := filepath.Join(dir, f.path)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(p, f.data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// restoreSeat puts the seat's files in place with the daemon stopped,
// which reads them when it starts.
func restoreSeat(ctx context.Context, archive []byte) error {
	if out, err := runCmd(ctx, "systemctl", "stop", service); err != nil {
		return fmt.Errorf("xvpn: stop the client's daemon: %v: %s", err, firstLine(out))
	}
	unpackErr := unpackSeat(archive, stateDir)
	if out, err := runCmd(ctx, "systemctl", "start", service); err != nil {
		return fmt.Errorf("xvpn: start the client's daemon: %v: %s", err, firstLine(out))
	}
	if unpackErr != nil {
		return fmt.Errorf("xvpn: account field %q: %w", FieldSession, unpackErr)
	}
	return waitForDaemon(ctx)
}

// forgetSeat empties the client's state in this container. The seat is
// not signed out at the vendor: the stored session must stay usable for
// the next start.
func forgetSeat(ctx context.Context) error {
	_, _ = runCmd(ctx, "systemctl", "stop", service)
	entries, err := os.ReadDir(stateDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(stateDir, e.Name())); err != nil {
			return err
		}
	}
	_, _ = runCmd(ctx, "systemctl", "start", service)
	return nil
}
