//go:build linux

package ptyrun

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// prompter asks for a name with the echo on and for a secret with the
// echo off, the way a login command does, and refuses a plain pipe.
const prompter = `
[ -t 0 ] || { echo "not a terminal"; exit 3; }
printf 'Your email: '; read -r e
printf 'Your password: '; /bin/stty -echo; read -r p; /bin/stty echo
printf '\n'
if [ "$p" = "s3cret" ]; then echo "Login Success. ($e)"; else echo "Login Failed."; exit 1; fi
`

func needsPTY(t *testing.T) {
	t.Helper()
	// Absolute paths: the suite is also run with a PATH that holds the Go
	// toolchain only.
	for _, f := range []string{"/dev/ptmx", "/bin/sh", "/bin/stty"} {
		if _, err := os.Stat(f); err != nil {
			t.Skipf("no %s on this machine", f)
		}
	}
}

func TestRunAnswersThePromptsOnATerminal(t *testing.T) {
	needsPTY(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := Run(ctx, []Step{
		{Prompt: "your email:", Reply: "someone@example.org"},
		{Prompt: "your password:", Reply: "s3cret"},
	}, "/bin/sh", "-c", prompter)
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Login Success.") {
		t.Fatalf("the command did not get its answers:\n%s", out)
	}
	if strings.Contains(out, "s3cret") || strings.Contains(out, "someone@example.org") {
		t.Fatalf("a reply is in the returned output:\n%s", out)
	}
}

func TestRunReturnsTheExitErrorAndTheOutput(t *testing.T) {
	needsPTY(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := Run(ctx, []Step{
		{Prompt: "Your email:", Reply: "someone@example.org"},
		{Prompt: "Your password:", Reply: "wrong"},
	}, "/bin/sh", "-c", prompter)
	if err == nil {
		t.Fatalf("a failed command returned no error:\n%s", out)
	}
	if !strings.Contains(out, "Login Failed.") {
		t.Fatalf("the output of the failed command is lost:\n%s", out)
	}
}

func TestRunSaysWhichPromptNeverCame(t *testing.T) {
	needsPTY(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := Run(ctx, []Step{{Prompt: "Passcode:", Reply: "1234"}}, "/bin/sh", "-c", "echo 'Already signed in.'")
	if !errors.Is(err, ErrPromptNotSeen) {
		t.Fatalf("err = %v, want ErrPromptNotSeen\n%s", err, out)
	}
	if !strings.Contains(out, "Already signed in.") {
		t.Fatalf("what the command printed is lost:\n%s", out)
	}
}

func TestRunStopsWaitingWhenTheContextEnds(t *testing.T) {
	needsPTY(t)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Run(ctx, []Step{{Prompt: "never printed", Reply: "x"}}, "/bin/sh", "-c", "/bin/sleep 30")
	if !errors.Is(err, ErrPromptNotSeen) {
		t.Fatalf("err = %v, want ErrPromptNotSeen", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("Run waited %s after the context ended", took)
	}
}
