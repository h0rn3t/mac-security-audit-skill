package main

import (
	"context"
	"encoding/json/v2"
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
		for id, want := range map[string]string{"filevault": fail, "sip": pass, "gatekeeper": pass, "firewall": pass, "guest": pass, "update-check": fail, "critical": pass, "backup": unknown, "bsi": manual} {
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
