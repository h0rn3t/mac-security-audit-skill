package main

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T, profile, version string) Report {
	t.Helper()
	return audit(t.Context(), profile, 5, func(_ context.Context, args []string) (string, string) {
		switch args[0] {
		case "/usr/bin/sw_vers":
			return version, ""
		case "/usr/bin/fdesetup":
			return "FileVault is Off.", ""
		case "/usr/bin/csrutil":
			return "System Integrity Protection status: enabled.", ""
		case "/usr/sbin/spctl":
			return "assessments enabled", ""
		case "/usr/libexec/ApplicationFirewall/socketfilterfw":
			return "Firewall is enabled. (State = 1)", ""
		case "/usr/bin/defaults":
			switch args[len(args)-1] {
			case "GuestEnabled", "AutomaticCheckEnabled":
				return "0", ""
			case "CriticalUpdateInstall":
				return "1", ""
			}
		}
		return "PRIVATE", ""
	})
}

func status(t *testing.T, r Report, id string) string {
	t.Helper()
	for _, item := range r.Items {
		if item.ID == id {
			return item.State
		}
	}
	t.Fatalf("missing %s", id)
	return ""
}

func TestProfiles(t *testing.T) {
	size := 0
	for _, profile := range []string{"basic", "developer", "strict"} {
		r := fixture(t, profile, "27.2.1")
		if len(r.Items) <= size {
			t.Fatal(profile)
		}
		size = len(r.Items)
		seen := map[string]bool{}
		for _, item := range r.Items {
			if seen[item.ID] || item.ID == "" || item.Note == "" {
				t.Fatal(item)
			}
			seen[item.ID] = true
		}
		for id, want := range map[string]string{"filevault": fail, "sip": pass, "gatekeeper": pass, "firewall": pass, "guest": pass, "update-check": fail, "critical": pass, "backup": unknown, "bsi": manual, "processes": unknown} {
			if got := status(t, r, id); got != want {
				t.Errorf("%s got %s want %s", id, got, want)
			}
		}
	}
}

func TestVersions(t *testing.T) {
	for _, tc := range []struct{ version, bsi, scoped string }{
		{"15.4", unsupported, unsupported}, {"26.0", unsupported, unsupported}, {"26.1", manual, unsupported}, {"27.3", manual, manual}, {"PRIVATE", unknown, unknown},
	} {
		r := fixture(t, "developer", tc.version)
		if status(t, r, "bsi") != tc.bsi || status(t, r, "scoped") != tc.scoped {
			t.Error(tc.version)
		}
	}
}

func TestReports(t *testing.T) {
	r := fixture(t, "developer", "PRIVATE")
	for _, format := range []string{"json", "html", "markdown"} {
		data, err := render(r, format)
		if err != nil || strings.Contains(string(data), "PRIVATE") || !strings.Contains(string(data), "FileVault") {
			t.Fatalf("%s %v", format, err)
		}
		if format == "markdown" && strings.Index(string(data), "FileVault") >= strings.Index(string(data), "Gatekeeper") {
			t.Fatal("order")
		}
	}
	path := filepath.Join(t.TempDir(), "report.json")
	data, err := render(r, "json")
	if err != nil {
		t.Fatal(err)
	}
	if err := save(path, data); err != nil {
		t.Fatal(err)
	}
	if err := save(path, []byte("overwrite")); err == nil {
		t.Fatal("overwrote report")
	}
	before, err := previous(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range before.Items {
		switch before.Items[i].ID {
		case "filevault":
			before.Items[i].State = pass
		case "sip":
			before.Items[i].State = fail
		case "backup":
			before.Items[i].State = fail
		}
		before.Items[i].Name = "PRIVATE"
	}
	if err := r.compare(before); err != nil {
		t.Fatal(err)
	}
	if len(r.Changes) != 3 || r.Fixed != 1 || r.New != 1 {
		t.Fatal(r.Changes)
	}
	raw, err := json.Marshal(r)
	if err != nil || strings.Contains(string(raw), "PRIVATE") {
		t.Fatal("unsafe history")
	}
	before.Profile = "strict"
	if r.compare(before) == nil {
		t.Fatal("different profile")
	}
}

func TestRejectHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	for _, v := range []string{"{}", "{", "{} {}", strings.Repeat(" ", 1<<20) + "{}"} {
		if err := os.WriteFile(path, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := previous(path); err == nil {
			t.Fatal("invalid history")
		}
	}
}

func TestReadFailures(t *testing.T) {
	for _, cmd := range [][]string{{"/missing/tool"}, {"/bin/sh", "-c", "echo 0; echo PRIVATE >&2"}, {"/bin/sh", "-c", "echo 1; exit 1"}} {
		if value, note := read(t.Context(), cmd); value != "" || note == "" || strings.Contains(note, "PRIVATE") {
			t.Errorf("unexpected result %q %q", value, note)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if value, note := read(ctx, []string{"/bin/echo", "PRIVATE"}); value != "" || note == "" {
		t.Fatal("cancelled command returned data")
	}
}

func TestDisplay(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"displaysleep 5", pass}, {"displaysleep 0", fail}, {"displaysleep 4\ndisplaysleep 6", fail},
		{"displaysleep 5\ndisplaysleep PRIVATE", unknown}, {"sleep 1", unknown}, {"displaysleep -1", unknown},
	} {
		got := display(tc.raw, "", 5)
		if got.State != tc.want || strings.Contains(got.Note, "PRIVATE") {
			t.Error(tc.raw, got)
		}
	}
}

func TestFlags(t *testing.T) {
	for _, args := range [][]string{{"-profile", "other"}, {"-format", "xml"}, {"-idle-minutes", "-1"}, {"-idle-minutes", "1441"}, {"unexpected"}} {
		var b strings.Builder
		if err := runCLI(t.Context(), args, &b); err == nil || b.Len() != 0 {
			t.Fatal(args)
		}
	}
}

func TestInvalidComparison(t *testing.T) {
	for _, mutate := range []func(*Report){
		func(r *Report) { r.IdleMinutes++ },
		func(r *Report) { r.Items[0].ID = r.Items[1].ID },
		func(r *Report) { r.Items[0].State = "PRIVATE" },
		func(r *Report) { r.Items = r.Items[1:] },
	} {
		now := fixture(t, "developer", "27.2")
		old := fixture(t, "developer", "27.2")
		mutate(&old)
		if now.compare(old) == nil {
			t.Fatal("invalid comparison accepted")
		}
	}
}

func TestUnknownOutput(t *testing.T) {
	r := audit(t.Context(), "developer", 5, func(context.Context, []string) (string, string) {
		return "FileVault is On.\nPRIVATE", ""
	})
	for _, item := range r.Items {
		if item.State == pass || item.State == fail || strings.Contains(item.Note, "PRIVATE") {
			t.Fatal(item)
		}
	}
}

func TestProcesses(t *testing.T) {
	const system = "    1 /sbin/launchd\n  420 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder\n  500 -zsh\n"
	for _, tc := range []struct {
		name, raw, reason, want, note string
	}{
		{"system only", system, "", pass, ""},
		{"temp folder", system + "  777 /private/tmp/payload\n", "", fail, "payload (тимчасова папка)"},
		{"translocated app", system + "  778 /private/var/folders/xy/T/AppTranslocation/A/d/Tool.app/Contents/MacOS/Tool\n", "", fail, "Tool (тимчасова папка)"},
		{"self excluded", system + "   99 /private/var/folders/xy/T/go-build1/exe/scripts\n", "", pass, ""},
		{"shared folder", system + "  779 /Users/Shared/upd\n", "", fail, "upd (спільна папка)"},
		{"downloads", system + "  780 /Users/bob/Downloads/My Tool\n", "", fail, "My Tool (Завантаження)"},
		{"hidden file", system + "  781 /usr/local/bin/.agent\n", "", fail, ".agent (прихований файл)"},
		{"hidden folder in Library", system + "  782 /Users/bob/Library/.cache/agent\n", "", fail, "agent (прихована папка)"},
		{"developer dot folders", system + "  783 /Users/bob/.vscode/extensions/x/bin/claude\n  784 /Users/bob/go/bin/gopls\n", "", pass, ""},
		{"duplicates collapse", system + "  785 /tmp/a\n  786 /tmp/a\n", "", fail, "Знайдено 1:"},
		{"unsafe name hidden", system + "  787 /tmp/PRIVATE|x\n", "", fail, "назву приховано"},
		{"command failed", "", "Утиліта недоступна", unknown, "Утиліта недоступна"},
		{"empty output", "", "", unknown, ""},
		{"unrecognized output", "PRIVATE", "", unknown, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := processes(tc.raw, tc.reason, 99)
			if got.ID != "processes" || got.State != tc.want || !strings.Contains(got.Note, tc.note) {
				t.Errorf("got %+v, want state %s and note containing %q", got, tc.want, tc.note)
			}
			if strings.Contains(got.Note, "bob") || strings.Contains(got.Note, "|") || strings.Contains(got.Note, "/") {
				t.Errorf("note leaks a path: %q", got.Note)
			}
		})
	}
	var many strings.Builder
	many.WriteString(system)
	for i := range 7 {
		fmt.Fprintf(&many, "  %d /tmp/p%d\n", 900+i, i)
	}
	if got := processes(many.String(), "", 99); !strings.Contains(got.Note, "Знайдено 7:") || !strings.Contains(got.Note, "та ще 2") {
		t.Errorf("long list not capped: %q", got.Note)
	}
}

func TestBrew(t *testing.T) {
	for _, tc := range []struct {
		name, raw, reason, want, note string
	}{
		{"all current", `{"formulae":[{"name":"go","outdated":false,"deprecated":false,"disabled":false}],"casks":[{"token":"firefox","name":["Firefox"],"outdated":false}]}`, "", pass, "brew update"},
		{"nothing installed", `{"formulae":[],"casks":[]}`, "", pass, ""},
		{"outdated", `{"formulae":[{"name":"openssl@3","outdated":true}],"casks":[{"token":"radar","name":["Radar"],"outdated":true}]}`, "", fail, "Потребують оновлення — 2: openssl@3, radar."},
		{"deprecated and disabled", `{"formulae":[{"name":"neofetch","deprecated":true},{"name":"old","disabled":true,"outdated":true}],"casks":[]}`, "", fail, "Без підтримки в Homebrew — 2: neofetch, old."},
		{"unsafe name hidden", `{"formulae":[{"name":"PRIVATE|x","outdated":true}],"casks":[]}`, "", fail, "назву приховано"},
		{"command failed", "", "Час очікування вичерпано", unknown, "Час очікування вичерпано"},
		{"not json", "PRIVATE", "", unknown, ""},
		{"unrelated json", `{"a":1}`, "", unknown, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := brew(tc.raw, tc.reason)
			if got.ID != "brew" || got.State != tc.want || !strings.Contains(got.Note, tc.note) || strings.Contains(got.Note, "PRIVATE") || strings.Contains(got.Note, "|") {
				t.Errorf("got %+v, want state %s and note containing %q", got, tc.want, tc.note)
			}
		})
	}
}

func TestApps(t *testing.T) {
	signed := "Executable=x\nIdentifier=a\nAuthority=Developer ID Application: PRIVATE (TEAM)\nTeamIdentifier=TEAM"
	for _, tc := range []struct {
		name  string
		files []string
		out   map[string]string
		want  string
		note  string
	}{
		{"all signed", []string{"A.app", "B.app"}, map[string]string{"A.app": signed, "B.app": signed}, pass, ""},
		{"unsigned and adhoc", []string{"A.app", "Bad Tool.app", "Local.app"}, map[string]string{"A.app": signed, "Bad Tool.app": "code object is not signed at all", "Local.app": "Executable=x\nSignature=adhoc"}, fail, "Без підпису розробника знайдено 2: Bad Tool (без підпису), Local (ad-hoc)."},
		{"other files ignored", []string{"A.app", "notes.txt"}, map[string]string{"A.app": signed}, pass, ""},
		{"unrecognized only", []string{"A.app", "B.app"}, map[string]string{"A.app": signed, "B.app": "PRIVATE"}, unknown, "Не вдалося перевірити — 1."},
		{"flagged with unrecognized", []string{"A.app", "B.app"}, map[string]string{"A.app": "code object is not signed at all"}, fail, "Не вдалося перевірити — 1."},
		{"no apps", nil, nil, unknown, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range tc.files {
				if err := os.Mkdir(filepath.Join(dir, f), 0700); err != nil {
					t.Fatal(err)
				}
			}
			run := func(_ context.Context, args []string) (string, string) {
				if len(args) != 3 || args[0] != "/usr/bin/codesign" || args[1] != "-dvv" {
					t.Fatalf("unexpected command %q", args)
				}
				if out, ok := tc.out[filepath.Base(args[2])]; ok {
					return out, ""
				}
				return "", "Утиліта повернула помилку або попередження"
			}
			got := apps(t.Context(), run, dir, filepath.Join(dir, "missing"))
			if got.ID != "apps" || got.State != tc.want || !strings.Contains(got.Note, tc.note) || strings.Contains(got.Note, "PRIVATE") || strings.Contains(got.Note, dir) {
				t.Errorf("got %+v, want state %s and note containing %q", got, tc.want, tc.note)
			}
		})
	}
}

func TestReadCodesign(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "U.app"), 0700); err != nil {
		t.Fatal(err)
	}
	if value, note := read(t.Context(), []string{"/usr/bin/codesign", "-dvv", "/bin/ls"}); note != "" || !strings.Contains(value, "Authority=") {
		t.Errorf("signed binary: %q %q", value, note)
	}
	if value, note := read(t.Context(), []string{"/usr/bin/codesign", "-dvv", filepath.Join(dir, "U.app")}); note != "" || value == "" {
		t.Errorf("invalid bundle: %q %q", value, note)
	}
}
