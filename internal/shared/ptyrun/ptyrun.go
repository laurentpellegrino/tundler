//go:build linux

// Package ptyrun runs a command on a pseudo-terminal and answers its
// prompts. Some vendor clients read a password with the terminal's echo
// switched off and refuse a plain pipe ("inappropriate ioctl for
// device"); this gives them the terminal they ask for without a person
// at it.
package ptyrun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Step is one prompt to wait for and the line to type in answer.
type Step struct {
	// Prompt is matched, case-insensitively, against what the command
	// printed since the previous answer.
	Prompt string
	// Reply is typed followed by a newline. It never appears in the
	// output Run returns.
	Reply string
}

// ErrPromptNotSeen is returned when the command ended, or the context
// expired, before one of the prompts was printed.
var ErrPromptNotSeen = errors.New("prompt not seen")

// Run starts name with args on a new pseudo-terminal, types the reply of
// each step once its prompt has been printed, then waits for the command
// to end. It returns everything the command printed, with every reply
// replaced by "<hidden>" (a terminal echoes what is typed unless the
// program switched the echo off), and the command's exit error if any.
func Run(ctx context.Context, steps []Step, name string, args ...string) (string, error) {
	master, slave, err := open()
	if err != nil {
		return "", err
	}
	defer master.Close()

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	// A session of its own with the pseudo-terminal as controlling
	// terminal: what a login shell gives a program, and what the
	// password prompt checks for.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		slave.Close()
		return "", err
	}
	slave.Close()

	var (
		mu   sync.Mutex
		out  strings.Builder
		done = make(chan struct{})
	)
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			if n > 0 {
				mu.Lock()
				out.Write(buf[:n])
				mu.Unlock()
			}
			if err != nil {
				return // EIO once the command closed its side
			}
		}
	}()
	printed := func() string {
		mu.Lock()
		defer mu.Unlock()
		return out.String()
	}

	var stepErr error
	from := 0
	for _, step := range steps {
		at, ok := waitFor(ctx, done, printed, from, step.Prompt)
		if !ok {
			stepErr = fmt.Errorf("%w: %q", ErrPromptNotSeen, step.Prompt)
			break
		}
		from = at
		if _, err := master.Write([]byte(step.Reply + "\n")); err != nil {
			stepErr = err
			break
		}
	}
	if stepErr != nil {
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		// A grandchild kept the terminal open: what was printed so far
		// is the answer.
	}

	text := printed()
	for _, step := range steps {
		if step.Reply != "" {
			text = strings.ReplaceAll(text, step.Reply, "<hidden>")
		}
	}
	text = strings.TrimSpace(strings.ReplaceAll(text, "\r", ""))
	if stepErr != nil {
		return text, stepErr
	}
	return text, waitErr
}

// waitFor polls what was printed after offset from until it holds
// prompt, and returns the offset just past it.
func waitFor(ctx context.Context, done <-chan struct{}, printed func() string, from int, prompt string) (int, bool) {
	want := strings.ToLower(prompt)
	check := func() (int, bool) {
		text := strings.ToLower(printed())
		if from > len(text) {
			return 0, false
		}
		if i := strings.Index(text[from:], want); i >= 0 {
			return from + i + len(want), true
		}
		return 0, false
	}
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if at, ok := check(); ok {
			return at, true
		}
		select {
		case <-ctx.Done():
			return 0, false
		case <-done:
			return check()
		case <-tick.C:
		}
	}
}

// open returns the two ends of a new pseudo-terminal.
func open() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("pseudo-terminal: %w", err)
	}
	var unlock int32
	if err := ioctl(master.Fd(), syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err != nil {
		master.Close()
		return nil, nil, fmt.Errorf("pseudo-terminal: unlock: %w", err)
	}
	var number uint32
	if err := ioctl(master.Fd(), syscall.TIOCGPTN, unsafe.Pointer(&number)); err != nil {
		master.Close()
		return nil, nil, fmt.Errorf("pseudo-terminal: number: %w", err)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		return nil, nil, fmt.Errorf("pseudo-terminal: %w", err)
	}
	return master, slave, nil
}

func ioctl(fd uintptr, request uintptr, arg unsafe.Pointer) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(arg)); errno != 0 {
		return errno
	}
	return nil
}
