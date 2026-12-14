package warp

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestUpstreamSnapshotParsing(t *testing.T) {
	t.Setenv("OPENCODE_WARP_NO_UPSTREAMS", "")
	t.Setenv("OPENCODE_WARP_UPSTREAMS", "http://one:1, http://two:2\r\nhttp://one:1\nhttp://three:3")
	path := filepath.Join(t.TempDir(), "upstreams.txt")
	input := "http://two:2\nhttp://four:4 # comment\n"
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	all, file, snap, err := loadUpstreamSnapshot(path)
	if err != nil || string(snap) != input || !slices.Equal(all, []string{"http://one:1", "http://two:2", "http://three:3", "http://four:4"}) || !slices.Equal(file, []string{"http://two:2", "http://four:4"}) {
		t.Fatalf("snapshot: %v %v %q %v", all, file, snap, err)
	}
	if err := os.WriteFile(path, []byte(input+"http://five:5\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := pruneUnchanged(path, snap, nil); err == nil {
		t.Fatal("pruned modified file")
	}
	if got := LoadUpstreamFileOnly(path); len(got) != 3 {
		t.Fatalf("new entries lost: %v", got)
	}
}

func TestUpstreamSnapshotErrors(t *testing.T) {
	t.Setenv("OPENCODE_WARP_NO_UPSTREAMS", "")
	t.Setenv("OPENCODE_WARP_UPSTREAMS", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "missing")
	if raw, _, snap, err := loadUpstreamSnapshot(path); err != nil || len(raw) > 0 || snap != nil {
		t.Fatalf("missing: %v %v", raw, err)
	}
	if _, _, _, err := loadUpstreamSnapshot(dir); err == nil {
		t.Fatal("ignored read error")
	}
	if err := os.WriteFile(path, []byte("http://one:1\n"+strings.Repeat("x", 1<<17)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, file, snap, err := loadUpstreamSnapshot(path); err == nil || file != nil || snap != nil {
		t.Fatal("partial read accepted")
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if raw, _, _, err := loadUpstreamSnapshot(path); err != nil || len(raw) > 0 {
		t.Fatalf("empty: %v %v", raw, err)
	}
}

func TestUpstreamSnapshotConcurrentWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list")
	snap := []byte("http://one:1\nhttp://two:2\n")
	if err := os.WriteFile(path, snap, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for _, url := range []string{"http://one:1", "http://two:2"} {
		go func() { done <- pruneUnchanged(path, snap, []FilteredUpstream{{RawURL: url}}) }()
	}
	a, b := <-done, <-done
	if (a == nil) == (b == nil) {
		t.Fatalf("want exactly one successful write, got %v and %v", a, b)
	}
	if got := LoadUpstreamFileOnly(path); len(got) != 1 {
		t.Fatalf("bad final list: %v", got)
	}
}
