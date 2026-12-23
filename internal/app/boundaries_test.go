package app_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gocake-dev/gocake/command"
	"github.com/gocake-dev/gocake/console"
	"github.com/gocake-dev/gocake/console/consoletest"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/orm"
	"github.com/gocake-dev/gocake/scaffold"

	"github.com/gocake-dev/gocake-saas/internal/app"
	"github.com/gocake-dev/gocake-saas/plugins/tenancy"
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

type inspectScopedEntity struct {
	orm.Entity
	ID          string `json:"id" orm:"id"`
	WorkspaceID string `json:"workspace_id" orm:"workspace_id"`
	Title       string `json:"title" orm:"title"`
}

type testScopedController struct {
	controller.BaseController
	*scaffold.Scaffold[inspectScopedEntity]
}

type testUnscopedController struct {
	controller.BaseController
	*scaffold.Scaffold[inspectScopedEntity]
}

func validateNonAdminScaffolds(report command.InspectReport) error {
	for _, ctrl := range report.Controllers {
		sc := ctrl.Scaffold
		if sc == nil {
			continue
		}
		if sc.AllowPublicWrites {
			return fmt.Errorf("scaffold controller %q enables allowPublicWrites (forbidden in gocake-saas)", ctrl.Name)
		}
		if len(sc.MissingAssociationOptions) > 0 {
			return fmt.Errorf(
				"scaffold controller %q writes associations without AssociationOptions (%v)",
				ctrl.Name,
				sc.MissingAssociationOptions,
			)
		}
		for _, assoc := range sc.Associations {
			if assoc.Writable && !sc.HasAssociationOptions {
				return fmt.Errorf(
					"scaffold controller %q marks association %q writable without AssociationOptions",
					ctrl.Name,
					assoc.Alias,
				)
			}
		}
		prefix := strings.ToLower(strings.TrimSpace(ctrl.Prefix))
		if prefix == "admin" || strings.HasPrefix(prefix, "admin/") {
			continue
		}
		if !sc.HasScopeQuery || !sc.HasAuthorize {
			return fmt.Errorf(
				"unscoped non-admin scaffold controller %q (hasScopeQuery=%v, hasAuthorize=%v)",
				ctrl.Name,
				sc.HasScopeQuery,
				sc.HasAuthorize,
			)
		}
		if (len(sc.Writes) > 0 || len(sc.WritableActions) > 0) && !sc.HasBeforeMarshal {
			return fmt.Errorf(
				"writable non-admin scaffold controller %q is missing BeforeMarshal tenant stamping",
				ctrl.Name,
			)
		}
	}
	return nil
}

func TestNonAdminScaffoldsAreTenantScoped(t *testing.T) {
	script := filepath.Join(repoRoot(t), "scripts", "check-boundaries.sh")
	dbPath := filepath.Join(t.TempDir(), "inspect-scope.sqlite")
	datasource.Drop("default")
	t.Setenv("DATABASE_URL", "sqlite:///"+dbPath)
	t.Cleanup(func() { datasource.Drop("default") })

	// 1. Inspect the production Application configuration and verify every non-admin scaffold.
	realApp, err := app.New(
		app.WithOptionalSecuritySalt(),
		app.WithAllowDevBillingInProd(),
		app.WithLogger(slog.New(slog.DiscardHandler)),
	)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	t.Cleanup(func() { _ = realApp.Close() })

	out := consoletest.NewStubOutput()
	errOut := consoletest.NewStubOutput()
	code, err := console.NewCommandRunner(realApp, "cake").Run(
		context.Background(),
		[]string{"cake", "inspect", "--json"},
		console.NewConsoleIo(out, errOut, nil),
	)
	if err != nil || code != console.CodeSuccess {
		t.Fatalf("cake inspect --json failed: code=%d err=%v out=%s", code, err, errOut.Output())
	}
	var report command.InspectReport
	if err := json.Unmarshal([]byte(out.Output()), &report); err != nil {
		t.Fatalf("invalid inspect JSON: %v\n%s", err, out.Output())
	}
	if err := validateNonAdminScaffolds(report); err != nil {
		t.Fatalf("production app violated scaffold scope gate: %v", err)
	}

	// Verify Auth, Tenancy, Activity, Billing, and Admin plugins appear in inspect report.
	pluginNames := map[string]bool{}
	for _, p := range report.Plugins {
		pluginNames[p.Name] = true
	}
	if !pluginNames["Auth"] || !pluginNames["Tenancy"] || !pluginNames["Activity"] || !pluginNames["Billing"] || !pluginNames["Admin"] {
		t.Fatalf("expected Auth, Tenancy, Activity, Billing, and Admin in inspect plugins, got %+v", report.Plugins)
	}

	// 2. Verify tenancy.Scoped passes both Go and shell script gates, and Admin prefix is exempt.
	tbl := orm.NewTable[inspectScopedEntity](orm.TableConfig{
		Alias:      "InspectItems",
		Table:      "inspect_items",
		Connection: "default",
		PrimaryKey: []string{"id"},
	})
	scopedReport := command.InspectReport{
		Controllers: controller.NewFactory().
			Register("ScopedItems", func() controller.Controller {
				return &testScopedController{Scaffold: tenancy.Scoped(tbl, "workspace_id", nil)}
			}).
			Register("Admin/UnscopedItems", func() controller.Controller {
				return &testUnscopedController{Scaffold: scaffold.New(tbl)}
			}).
			Inspect(),
	}
	if err := validateNonAdminScaffolds(scopedReport); err != nil {
		t.Fatalf("expected scoped non-admin + admin scaffold to pass: %v", err)
	}
	scopedRaw, err := json.Marshal(scopedReport)
	if err != nil {
		t.Fatal(err)
	}
	passCmd := exec.Command(script, "--check-scaffolds")
	passCmd.Stdin = strings.NewReader(string(scopedRaw))
	if passOut, err := passCmd.CombinedOutput(); err != nil {
		t.Fatalf("check-boundaries --check-scaffolds rejected valid report: %v\n%s", err, passOut)
	}

	// 3. Verify an unscoped non-admin scaffold is caught by BOTH Go and shell script gates.
	unscopedReport := command.InspectReport{
		Controllers: controller.NewFactory().
			Register("UnsafeItems", func() controller.Controller {
				return &testUnscopedController{Scaffold: scaffold.New(tbl)}
			}).
			Inspect(),
	}
	if err := validateNonAdminScaffolds(unscopedReport); err == nil || !strings.Contains(err.Error(), "UnsafeItems") {
		t.Fatalf("expected validateNonAdminScaffolds to reject UnsafeItems, got %v", err)
	}
	unscopedRaw, err := json.Marshal(unscopedReport)
	if err != nil {
		t.Fatal(err)
	}
	failCmd := exec.Command(script, "--check-scaffolds")
	failCmd.Stdin = strings.NewReader(string(unscopedRaw))
	if failOut, err := failCmd.CombinedOutput(); err == nil || !strings.Contains(string(failOut), "UnsafeItems") {
		t.Fatalf("expected check-boundaries --check-scaffolds to reject UnsafeItems, err=%v out=%s", err, failOut)
	}

	// 4. Verify allowPublicWrites is rejected everywhere (including Admin scaffolds),
	//    and writable non-admin scaffolds missing BeforeMarshal are rejected by both gates.
	publicAdminReport := command.InspectReport{
		Controllers: controller.NewFactory().
			Register("Admin/PublicItems", func() controller.Controller {
				s := scaffold.New(tbl)
				s.Writes = scaffold.AllowAllWrites
				s.AllowPublicWrites = true
				s.FormFields = []string{"title"}
				return &testUnscopedController{Scaffold: s}
			}).
			Inspect(),
	}
	if err := validateNonAdminScaffolds(publicAdminReport); err == nil || !strings.Contains(err.Error(), "allowPublicWrites") {
		t.Fatalf("expected validateNonAdminScaffolds to reject Admin/PublicItems allowPublicWrites, got %v", err)
	}
	publicAdminRaw, err := json.Marshal(publicAdminReport)
	if err != nil {
		t.Fatal(err)
	}
	pubCmd := exec.Command(script, "--check-scaffolds")
	pubCmd.Stdin = strings.NewReader(string(publicAdminRaw))
	if pubOut, err := pubCmd.CombinedOutput(); err == nil || !strings.Contains(string(pubOut), "allowPublicWrites") {
		t.Fatalf("expected check-boundaries --check-scaffolds to reject allowPublicWrites, err=%v out=%s", err, pubOut)
	}

	noBeforeMarshalReport := command.InspectReport{
		Controllers: controller.NewFactory().
			Register("WritableNoStamp", func() controller.Controller {
				s := tenancy.Scoped(tbl, "workspace_id", nil)
				s.Writes = scaffold.AllowAllWrites
				s.FormFields = []string{"title"}
				s.BeforeMarshal = nil
				return &testScopedController{Scaffold: s}
			}).
			Inspect(),
	}
	if err := validateNonAdminScaffolds(noBeforeMarshalReport); err == nil || !strings.Contains(err.Error(), "BeforeMarshal") {
		t.Fatalf("expected validateNonAdminScaffolds to reject WritableNoStamp missing BeforeMarshal, got %v", err)
	}
	noBMRaw, err := json.Marshal(noBeforeMarshalReport)
	if err != nil {
		t.Fatal(err)
	}
	bmCmd := exec.Command(script, "--check-scaffolds")
	bmCmd.Stdin = strings.NewReader(string(noBMRaw))
	if bmOut, err := bmCmd.CombinedOutput(); err == nil || !strings.Contains(string(bmOut), "BeforeMarshal") {
		t.Fatalf("expected check-boundaries --check-scaffolds to reject missing BeforeMarshal, err=%v out=%s", err, bmOut)
	}
}
