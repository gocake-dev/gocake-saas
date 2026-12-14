package app_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// internal/app -> repo root
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func TestBoundaryScriptSyntheticDeps(t *testing.T) {
	script := filepath.Join(repoRoot(t), "scripts", "check-boundaries.sh")
	const mod = "github.com/gocake-dev/gocake-saas"

	cases := []struct {
		name    string
		input   string
		wantErr string
	}{
		{
			name: "valid_isolated_plugins_and_subpackages",
			input: strings.Join([]string{
				mod + "/plugins/auth|fmt " + mod + "/plugins/auth/internal_tokens|" + mod + "/testutil " + mod + "/plugins/auth",
				mod + "/plugins/tenancy|context " + mod + "/plugins/tenancy/scope|" + mod + "/testutil",
			}, "\n"),
		},
		{
			name:    "direct_cross_plugin_dependency",
			input:   mod + "/plugins/auth|" + mod + "/plugins/tenancy|",
			wantErr: "forbidden cross-plugin dependency",
		},
		{
			name:    "transitive_cross_plugin_dependency_via_deps",
			input:   mod + "/plugins/auth|" + mod + "/pkg/bridge " + mod + "/plugins/billing|",
			wantErr: "forbidden cross-plugin dependency",
		},
		{
			name:    "cross_plugin_test_import",
			input:   mod + "/plugins/auth|fmt|" + mod + "/plugins/tenancy",
			wantErr: "forbidden cross-plugin test import",
		},
		{
			name:    "plugin_importing_internal_package",
			input:   mod + "/plugins/auth|" + mod + "/internal/app|",
			wantErr: "forbidden internal import",
		},
		{
			name:    "plugin_importing_internal_root",
			input:   mod + "/plugins/billing|" + mod + "/internal|",
			wantErr: "forbidden internal import",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(script, "--check-deps", mod)
			cmd.Stdin = strings.NewReader(tc.input + "\n")
			out, err := cmd.CombinedOutput()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected success, got err=%v out=%s", err, out)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected failure containing %q, got success out=%s", tc.wantErr, out)
			}
			if !strings.Contains(string(out), tc.wantErr) {
				t.Fatalf("output %q does not contain %q", string(out), tc.wantErr)
			}
		})
	}
}

func TestBoundaryScriptRejectsUnlistedJSAndGoListViolations(t *testing.T) {
	root := repoRoot(t)
	script := filepath.Join(root, "scripts", "check-boundaries.sh")

	// 1. Copy webroot into a temp workspace and add an unlisted .js file.
	tmpRoot := t.TempDir()
	copyFile := func(srcRel, dstRel string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, srcRel))
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(tmpRoot, dstRel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	copyFile("webroot/js/SHA256SUMS", "webroot/js/SHA256SUMS")
	copyFile("webroot/js/htmx.min.js", "webroot/js/htmx.min.js")
	if err := os.WriteFile(filepath.Join(tmpRoot, "webroot", "js", "unlisted.js"), []byte("console.log('x');\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	jsCmd := exec.Command(script)
	jsCmd.Env = append(os.Environ(), "GOCAKE_BOUNDARIES_ROOT="+tmpRoot)
	out, err := jsCmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected unlisted JS file to fail boundary check, got success:\n%s", out)
	}
	if !strings.Contains(string(out), "unlisted.js") {
		t.Fatalf("expected error mentioning unlisted.js, got:\n%s", out)
	}

	// 2. Remove the unlisted JS file and create a real synthetic Go module with a transitive
	//    cross-plugin dependency and an internal/ dependency, verifying go list catches both.
	if err := os.Remove(filepath.Join(tmpRoot, "webroot", "js", "unlisted.js")); err != nil {
		t.Fatal(err)
	}
	writeGo := func(rel, content string) {
		t.Helper()
		p := filepath.Join(tmpRoot, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeGo("go.mod", "module example.com/synth\n\ngo 1.25.0\n")
	writeGo("internal/secret/secret.go", "package secret\nconst Key = 1\n")
	writeGo("pkg/bridge/bridge.go", "package bridge\nimport _ \"example.com/synth/plugins/b\"\n")
	writeGo("plugins/b/b.go", "package b\nconst V = 1\n")
	writeGo("plugins/a/a.go", "package a\nimport (\n\t_ \"example.com/synth/internal/secret\"\n\t_ \"example.com/synth/pkg/bridge\"\n)\n")

	modCmd := exec.Command(script)
	modCmd.Env = append(os.Environ(), "GOCAKE_BOUNDARIES_ROOT="+tmpRoot)
	modOut, modErr := modCmd.CombinedOutput()
	if modErr == nil {
		t.Fatalf("expected synthetic module violations to fail boundary check, got success:\n%s", modOut)
	}
	if !strings.Contains(string(modOut), "forbidden internal import") || !strings.Contains(string(modOut), "forbidden cross-plugin dependency") {
		t.Fatalf("expected both internal and transitive cross-plugin violations, got:\n%s", modOut)
	}
}
