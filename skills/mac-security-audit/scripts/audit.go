// Command audit reports local macOS security settings in Ukrainian.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	pass        = "Відповідає"
	fail        = "Відхилення"
	unknown     = "Не перевірено"
	manual      = "Перевірити вручну"
	unsupported = "Не підтримується"
	high        = "Високий"
	medium      = "Середній"
)

type Item struct {
	ID, Name, State, Priority, Note string
}

type Report struct {
	Schema                       int
	Sources                      []Source
	Profile, Version, Arch, Date string
	IdleMinutes                  int
	Items                        []Item
	Summary, Scope               string
	Compared                     bool
	Changes                      []string
	Fixed, New                   int
}

// Only fixed messages may reach the report on a failed or noisy command.
func read(ctx context.Context, args []string) (string, string) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	var warnings bytes.Buffer
	cmd.Stderr = &warnings
	out, err := cmd.Output()
	var exitErr *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return "", "Час очікування вичерпано"
	case err != nil && !errors.As(err, &exitErr):
		return "", "Утиліта недоступна"
	case err != nil && args[0] == "/usr/bin/defaults":
		return "", "Не вдалося прочитати локальний параметр"
	case err != nil || len(bytes.TrimSpace(warnings.Bytes())) != 0:
		return "", "Утиліта повернула помилку або попередження"
	}
	return strings.TrimSpace(string(out)), ""
}

func audit(ctx context.Context, profile string, idle int, run func(context.Context, []string) (string, string)) Report {
	version, _ := run(ctx, []string{"/usr/bin/sw_vers", "-productVersion"})
	if !regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){1,3}$`).MatchString(version) {
		version = "версію не визначено"
	}
	r := Report{Schema: 1, Sources: sources, Profile: profile, Version: version, Arch: runtime.GOARCH, Date: time.Now().Format(time.RFC3339), IdleMinutes: idle,
		Scope: "Параметри відображають локальні записи. Політики організації можуть їх змінювати. Ручні пункти не входять до автоматичних результатів. Перевірка не визначає наявності шкідливих програм."}
	// Only exact, complete responses qualify as evidence. Missing preferences have no assumed defaults.
	check := func(id, name, priority, advice string, cmd []string, bad string, good ...string) {
		value, reason := run(ctx, cmd)
		item := Item{id, name, unknown, priority, advice}
		switch {
		case reason != "":
			item.Note = reason + ". " + advice
		case slices.Contains(good, value):
			item.State = pass
			item.Priority = "—"
			item.Note = "Увімкнено."
			if id == "guest" {
				item.Note = "Гостьовий вхід вимкнено."
			}
		case value == bad:
			item.State = fail
			item.Note = "Вимкнено. " + advice
			if id == "guest" {
				item.Note = "Гостьовий вхід увімкнено. " + advice
			}
		default:
			item.Note = "Стан не розпізнано. " + advice
		}
		r.Items = append(r.Items, item)
	}
	check("filevault", "FileVault", high, "Перевірте шифрування диска в налаштуваннях FileVault.", []string{"/usr/bin/fdesetup", "status"}, "FileVault is Off.", "FileVault is On.")
	check("sip", "Захист цілісності системи (SIP)", high, "Уточніть стан SIP в адміністратора.", []string{"/usr/bin/csrutil", "status"}, "System Integrity Protection status: disabled.", "System Integrity Protection status: enabled.")
	check("gatekeeper", "Gatekeeper", high, "Перегляньте дозволені джерела програм у розділі «Приватність і безпека».", []string{"/usr/sbin/spctl", "--status"}, "assessments disabled", "assessments enabled")
	check("firewall", "Брандмауер", high, "Перегляньте параметри в розділі «Мережа» → «Брандмауер».", []string{"/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"}, "Firewall is disabled. (State = 0)", "Firewall is enabled. (State = 1)", "Firewall is enabled. (State = 2)", "Firewall is set to block all non-essential incoming connections. (State = 2)")
	for _, p := range []struct{ id, name, priority, domain, key, advice string }{
		{"update-check", "Автоматична перевірка оновлень", high, "SoftwareUpdate", "AutomaticCheckEnabled", "Перевірте пошук оновлень у розділі «Оновлення ПЗ»."},
		{"critical", "Автоматичне встановлення критичних оновлень", high, "SoftwareUpdate", "CriticalUpdateInstall", "Перевірте встановлення оновлень безпеки."},
		{"data", "Автоматичне оновлення системних даних", high, "SoftwareUpdate", "ConfigDataInstall", "Перевірте встановлення системних даних у розділі «Оновлення ПЗ»."},
		{"os", "Автоматичне встановлення оновлень macOS", medium, "SoftwareUpdate", "AutomaticallyInstallMacOSUpdates", "Перевірте автоматичне встановлення macOS у розділі «Оновлення ПЗ»."},
		{"store", "Автоматичні оновлення App Store", medium, "commerce", "AutoUpdate", "Перегляньте автоматичні оновлення в App Store."},
		{"guest", "Гостьовий вхід", medium, "loginwindow", "GuestEnabled", "Перевірте, чи потрібен гостьовий вхід у розділі «Користувачі та групи»."},
		{"backup", "Автоматичне резервування Time Machine", high, "TimeMachine", "AutoBackup", "Перевірте розклад Time Machine або наявність іншої автоматичної копії."},
	} {
		good, bad := "1", "0"
		if p.id == "guest" {
			good, bad = bad, good
		}
		check(p.id, p.name, p.priority, p.advice, []string{"/usr/bin/defaults", "read", "/Library/Preferences/com.apple." + p.domain, p.key}, bad, good)
	}
	value, reason := run(ctx, []string{"/usr/bin/pmset", "-g", "custom"})
	r.Items = append(r.Items, display(value, reason, idle))
	r.checklist()
	r.summarize()
	return r
}

// Display sleep is separate from the password requirement and screen saver.
func display(value, reason string, limit int) Item {
	item := Item{"display", "Вимкнення дисплея за бездіяльності", unknown, medium, fmt.Sprintf("Перевірте всі режими живлення. Орієнтир — до %d хв.", limit)}
	if reason != "" {
		item.Note = reason + ". " + item.Note
		return item
	}
	worst := -1
	for line := range strings.Lines(value) {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "displaysleep" {
			continue
		}
		if len(fields) != 2 {
			return item
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil || n < 0 || n > 1440 {
			return item
		}
		if n == 0 {
			item.State = fail
			item.Note = "В одному з режимів таймер вимкнено. " + item.Note
			return item
		}
		worst = max(worst, n)
	}
	if worst > 0 {
		item.State = pass
		if worst > limit {
			item.State = fail
		} else {
			item.Priority = "—"
		}
		item.Note = fmt.Sprintf("Найдовший таймер — %d хв. Орієнтир — до %d хв. Це окремо від блокування.", worst, limit)
	}
	return item
}
