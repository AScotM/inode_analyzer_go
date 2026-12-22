// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeFixture(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func scanFixture(t *testing.T, root string, follow, duplicates bool) *Analyzer {
	t.Helper()
	a := newAnalyzer(Options{Root: root, Threads: 2, Samples: 20, AuditLimit: 100, Follow: follow, Duplicates: duplicates, Quiet: true})
	a.scan(context.Background())
	if duplicates {
		a.detectDuplicates(context.Background())
	}
	return a
}

func candidateFor(t *testing.T, path string) FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	dev, ino, links, uid, gid := statData(info)
	st := info.Sys().(*syscall.Stat_t)
	return FileInfo{
		Path: path, Size: info.Size(), Modified: info.ModTime(),
		Device: dev, Inode: ino, Links: links, Owner: uid, Group: gid,
		Changed: time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec)),
	}
}

func TestTopRanking(t *testing.T) {
	var list []FileInfo
	less := func(a, b FileInfo) bool {
		if a.Size == b.Size {
			return a.Path < b.Path
		}
		return a.Size > b.Size
	}
	for _, f := range []FileInfo{
		{Path: "a", Size: 1}, {Path: "b", Size: 5}, {Path: "c", Size: 2},
		{Path: "d", Size: 5}, {Path: "e", Size: 0}, {Path: "f", Size: 8},
	} {
		list = topFile(list, f, 3, less)
	}
	if len(list) != 3 || list[0].Path != "f" || list[1].Path != "b" || list[2].Path != "d" {
		t.Fatalf("wrong ranking: %+v", list)
	}
}

func TestHardlinkAccounting(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	writeFixture(t, first, "abc")
	if err := os.Link(first, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	a := scanFixture(t, root, false, false)
	s := a.stats
	if s.Files != 2 || s.UniqueInodes != 1 || s.HardlinkAliases != 1 || s.LogicalBytes != 6 || s.UniqueLogicalBytes != 3 {
		t.Fatalf("bad accounting: %+v", s)
	}
	info, err := os.Stat(first)
	if err != nil {
		t.Fatal(err)
	}
	if s.PhysicalBytes != int64(info.Sys().(*syscall.Stat_t).Blocks)*512 {
		t.Fatal("allocated bytes must be counted once")
	}
	if warnings := verifySummary(s); len(warnings) != 0 {
		t.Fatal(warnings)
	}
}

func TestDuplicatesExcludeHardlinks(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	writeFixture(t, first, "same")
	writeFixture(t, filepath.Join(root, "copy"), "same")
	if err := os.Link(first, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	a := scanFixture(t, root, false, true)
	if len(a.stats.Duplicates) != 1 || a.stats.Duplicates[0].WastedSpace != 4 || len(a.stats.Duplicates[0].Files) != 2 {
		t.Fatalf("unexpected duplicates: %+v / errors %d", a.stats.Duplicates, a.stats.Errors)
	}
}

func TestSymlinkPolicyAndCycles(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "file"), "abc")
	if err := os.Symlink("file", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", filepath.Join(root, "broken")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", filepath.Join(root, "cycle")); err != nil {
		t.Fatal(err)
	}
	a := scanFixture(t, root, false, false)
	if a.stats.Files != 1 || a.stats.Symlinks != 3 || a.stats.BrokenSymlinks != 1 || a.stats.Directories != 1 {
		t.Fatalf("unexpected no-follow scan: %+v", a.stats)
	}
	b := scanFixture(t, root, true, false)
	if b.stats.Files != 2 || b.stats.UniqueInodes != 1 || b.stats.FollowedFileLinks != 1 || b.stats.Directories != 1 {
		t.Fatalf("unexpected followed scan: %+v", b.stats)
	}
}

func TestHashValidCandidate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data")
	writeFixture(t, path, "hello")
	hash, err := fileHash(context.Background(), candidateFor(t, path), false)
	expected := sha256.Sum256([]byte("hello"))
	if err != nil || hash != hex.EncodeToString(expected[:]) {
		t.Fatalf("hash=%s err=%v", hash, err)
	}
}

func TestHashRejectsReplacement(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "data")
	writeFixture(t, path, "same")
	expected := candidateFor(t, path)
	newPath := filepath.Join(root, "new")
	writeFixture(t, newPath, "same")
	if err := os.Chtimes(newPath, expected.Modified, expected.Modified); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(newPath, path); err != nil {
		t.Fatal(err)
	}
	if _, err := fileHash(context.Background(), expected, false); err == nil {
		t.Fatal("replacement inode accepted")
	}
}

func TestHashRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "data")
	writeFixture(t, path, "hello")
	expected := candidateFor(t, path)
	if err := os.Rename(path, filepath.Join(root, "target")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target", path); err != nil {
		t.Fatal(err)
	}
	if _, err := fileHash(context.Background(), expected, false); err == nil {
		t.Fatal("unexpected symlink followed")
	}
}

func TestHashRejectsFIFO(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "data")
	writeFixture(t, path, "hello")
	expected := candidateFor(t, path)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := fileHash(context.Background(), expected, false); err == nil {
		t.Fatal("FIFO was not rejected")
	}
}

func TestDepthAndExclusion(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "nested")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(root, "include.txt"), "a")
	writeFixture(t, filepath.Join(root, "exclude.tmp"), "b")
	writeFixture(t, filepath.Join(dir, "deep.txt"), "c")
	a := newAnalyzer(Options{Root: root, Threads: 1, Samples: 10, MaxDepth: 1, Excludes: []string{"*.tmp"}, Quiet: true})
	a.scan(context.Background())
	if a.stats.Files != 1 || a.stats.Directories != 2 {
		t.Fatalf("unexpected depth/exclusion: %+v", a.stats)
	}
}

func TestCapacityAndUnavailable(t *testing.T) {
	if value := utilizationBar(2, 1); value != "N/A" {
		t.Fatalf("invalid capacity: %q", value)
	}
	if value := utilizationBar(0, 0); value != "N/A" {
		t.Fatalf("unavailable capacity: %q", value)
	}
	if value := filesystemInodeUsage(FileSystemInfo{Inodes: 100, FreeInodes: 25}); value != 75 {
		t.Fatalf("unexpected inode usage: %f", value)
	}
}

func TestLunarStyle(t *testing.T) {
	prevColor, prevASCII := terminalColor, terminalASCII
	defer func(){ terminalColor, terminalASCII = prevColor, prevASCII }()
	terminalColor, terminalASCII = false, true
	if got := utilizationBar(25, 100); !strings.Contains(got, "######") || !strings.Contains(got, "25.00%") || strings.Contains(got, "\x1b") {
		t.Fatalf("unexpected ASCII bar %q", got)
	}
	terminalColor, terminalASCII = true, false
	if got := utilizationBar(50, 100); !strings.Contains(got, lunarBlue) || !strings.Contains(got, "━") {
		t.Fatalf("unexpected lunar bar %q", got)
	}
}

func TestTerminalControls(t *testing.T) {
	if got := safeText("test\x1b[31m\n\u202e"); got != "test?[31m??" {
		t.Fatalf("unsafe path: %q", got)
	}
	if got := number(-123); got != "-123" {
		t.Fatalf("wrong signed grouping: %q", got)
	}
	if got := number(-1234); got != "-1,234" {
		t.Fatalf("wrong signed grouping: %q", got)
	}
}

func TestExportsAndHTML(t *testing.T) {
	root := t.TempDir()
	s := Stats{Version: analyzerVersion, Root: "<script>alert(1)</script>", Files: 1, LargestFiles: []FileInfo{{Path: "<img onerror=alert(1)>", Size: 100}}}
	jsonPath := filepath.Join(root, "report.json")
	if err := writeJSON(jsonPath, s); err != nil {
		t.Fatal(err)
	}
	loaded, err := readJSON(jsonPath)
	if err != nil || loaded.Root != s.Root || loaded.Files != 1 {
		t.Fatalf("snapshot mismatch: %+v %v", loaded, err)
	}
	htmlPath := filepath.Join(root, "report.html")
	if err := writeHTML(htmlPath, s); err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"--gold:#efd09d", "overview-grid", "&lt;script&gt;", "&lt;img", "Inode utilization", "N/A"} {
		if !strings.Contains(string(html), expected) {
			t.Errorf("missing %q", expected)
		}
	}
	if strings.Contains(string(html), "<script>") || strings.Contains(string(html), "<img onerror") {
		t.Fatal("unescaped path in HTML")
	}
	if err := writeCSV(filepath.Join(root, "report.csv"), s); err != nil {
		t.Fatal(err)
	}
	if err := writeXML(filepath.Join(root, "report.xml"), s); err != nil {
		t.Fatal(err)
	}
}

func TestCanceledScan(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "data"), "hello")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a := newAnalyzer(Options{Root:root, Threads:2, Samples:10, Quiet:true})
	a.scan(ctx)
	if a.stats.Files != 0 {
		t.Fatalf("canceled scan collected files: %+v", a.stats)
	}
}
