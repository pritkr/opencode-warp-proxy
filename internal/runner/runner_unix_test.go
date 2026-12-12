//go:build !windows

package runner

import (
	"os"
	"strings"
	"testing"
)

func TestIsTerminalReaderDevNull(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Skipf("open /dev/null: %v", err)
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		t.Fatalf("stat /dev/null: %v", err)
	}
	if fi.Mode()&os.ModeCharDevice == 0 {
		t.Skipf("%s is not a character device on this platform", os.DevNull)
	}
	if isTerminalReader(f) {
		t.Fatal("/dev/null misdetected as a terminal")
	}
}

func TestIsTerminalReaderNonTerminalReaders(t *testing.T) {
	if isTerminalReader(nil) {
		t.Fatal("nil reader misdetected as a terminal")
	}
	if isTerminalReader(strings.NewReader("x")) {
		t.Fatal("non-file reader misdetected as a terminal")
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() { _ = r.Close() }()
	defer func() { _ = w.Close() }()
	if isTerminalReader(r) {
		t.Fatal("pipe misdetected as a terminal")
	}
}
