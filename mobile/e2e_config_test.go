package mobile

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestStartE2EScanRejectsInvalidKeyBeforeResolverProbes(t *testing.T) {
	tests := []struct {
		name string
		key  string
	}{
		{"empty", ""},
		{"whitespace", " \t\n "},
		{"too short", strings.Repeat("ab", 31)},
		{"too long", strings.Repeat("ab", 33)},
		{"odd length", strings.Repeat("a", 63)},
		{"non hexadecimal", strings.Repeat("xy", 32)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			listener := newCaptureListener()
			StartE2EScan(dir, &ScanConfig{
				E2EDomain: "tunnel.example",
				E2EPubKey: test.key,
				Targets:   "127.0.0.1\n127.0.0.2",
			}, listener)
			select {
			case <-listener.done:
			case <-time.After(time.Second):
				t.Fatal("invalid key did not fail before resolver probing")
			}
			listener.mu.Lock()
			defer listener.mu.Unlock()
			if !strings.Contains(listener.doneErr, "public key") || !strings.Contains(listener.doneErr, "64 hexadecimal") {
				t.Fatalf("expected clear public-key configuration error, got %q", listener.doneErr)
			}
			if listener.progress != 0 || len(listener.results) != 0 || listener.logs != 0 || listener.savedPath != "" {
				t.Fatalf("invalid key started resolver work: progress=%d results=%v logs=%d saved=%q",
					listener.progress, listener.results, listener.logs, listener.savedPath)
			}
			files, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(files) != 0 {
				t.Fatalf("invalid key created scan artifacts: %v", files)
			}
		})
	}
}

func TestValidateE2EPublicKeyAcceptsProductionKeyEncoding(t *testing.T) {
	for _, key := range []string{strings.Repeat("ab", 32), strings.Repeat("AB", 32), " \n" + strings.Repeat("01", 32) + "\t "} {
		if err := validateE2EPublicKey(key); err != nil {
			t.Fatalf("valid 32-byte hexadecimal public key rejected: %v", err)
		}
	}
}
