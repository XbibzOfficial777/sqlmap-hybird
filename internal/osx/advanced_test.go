package osx

import (
	"context"
	"strings"
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
)

func TestAdvancedFlagsHaveAnExplicitPreconditionList(t *testing.T) {
	for _, flag := range []string{"os-pwn", "os-smb", "os-bof", "udf-inject", "sh-lib", "priv-esc"} {
		rep, ok := AdvancedReport(flag)
		if !ok {
			t.Errorf("%s has no capability description", flag)
			continue
		}
		if !strings.Contains(rep, flag) || len(strings.Split(rep, "\n")) < 2 {
			t.Errorf("%s report is not informative:\n%s", flag, rep)
		}
	}
	if _, ok := AdvancedReport("not-a-flag"); ok {
		t.Error("an unknown flag must not report a capability")
	}
}

func TestUDFPlanRequiresMySQLAndALibrary(t *testing.T) {
	if _, err := UDFPlan("postgresql", "/tmp/x.so"); err == nil {
		t.Fatal("--udf-inject must refuse a dialect without SONAME loading")
	}
	if _, err := UDFPlan("mysql", ""); err == nil {
		t.Fatal("--udf-inject must require --sh-lib")
	}
	stmts, err := UDFPlan("MySQL", "/usr/lib/mysql/plugin/lib_mysqludf_sys.so")
	if err != nil {
		t.Fatal(err)
	}
	if len(stmts) != 2 || !strings.Contains(stmts[0], "SONAME") {
		t.Fatalf("plan = %v", stmts)
	}
}

func TestRegistrySQLIsDialectGated(t *testing.T) {
	if _, err := RegistrySQL("reg-read", "HKLM\\x", "v", "", "", "MySQL"); err == nil {
		t.Fatal("the registry must be refused on a non-MSSQL target")
	}
	q, err := RegistrySQL("reg-read", `HKLM\SOFTWARE\X`, "Version", "", "", "Microsoft SQL Server")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(q, "xp_regread") {
		t.Errorf("read query = %q", q)
	}
	w, err := RegistrySQL("reg-add", `HKLM\SOFTWARE\X`, "Version", "1.2.3", "", "mssql")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(w, "xp_regwrite") || !strings.Contains(w, "REG_SZ") {
		t.Errorf("write query = %q", w)
	}
	if _, err := RegistrySQL("reg-nope", "k", "v", "", "", "mssql"); err == nil {
		t.Fatal("an unknown registry operation must be reported")
	}
	// A quote in the key must not break the statement.
	q, _ = RegistrySQL("reg-read", "HKLM\\it's", "v", "", "", "mssql")
	if !strings.Contains(q, "it''s") {
		t.Errorf("quote not escaped: %q", q)
	}
}

func TestVerifyAdvancedGatesOnWriteCapability(t *testing.T) {
	o := cli.Defaults()
	if err := VerifyAdvanced(context.Background(), "os-pwn", o, "mysql", false); err == nil {
		t.Fatal("--os-pwn without a write-capable channel must be refused")
	}
	if err := VerifyAdvanced(context.Background(), "os-pwn", o, "mysql", true); err != nil {
		t.Fatalf("--os-pwn with writes should pass: %v", err)
	}
	if err := VerifyAdvanced(context.Background(), "udf-inject", o, "mysql", true); err == nil {
		t.Fatal("--udf-inject without --sh-lib must be refused")
	}
}

func TestStackedAvailable(t *testing.T) {
	if !StackedAvailable("stacked queries") {
		t.Error("stacked queries must be detected")
	}
	if StackedAvailable("boolean-based blind") {
		t.Error("a blind finding cannot run stacked statements")
	}
}
