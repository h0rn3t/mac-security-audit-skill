// Command audit reports local macOS security settings in Ukrainian.
package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	case args[0] == "/usr/bin/codesign":
		// codesign -d reports on stderr and exits 1 for unsigned code.
		return strings.TrimSpace(warnings.String()), ""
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
	value, reason = run(ctx, []string{"/bin/ps", "-axo", "pid=,comm="})
	r.Items = append(r.Items, processes(value, reason, os.Getpid()))
	home, _ := os.UserHomeDir()
	r.Items = append(r.Items, apps(ctx, run, "/Applications", filepath.Join(home, "Applications")))
	brewItem := Item{"brew", "Пакети Homebrew", unsupported, "—", "Homebrew не знайдено."}
	for _, bin := range []string{"/opt/homebrew/bin/brew", "/usr/local/bin/brew"} {
		if _, err := os.Stat(bin); err == nil {
			// brew reads only its local cache here: no update, analytics or network.
			value, reason = run(ctx, []string{"/usr/bin/env", "HOME=" + home, "HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_ANALYTICS=1", "HOMEBREW_NO_ENV_HINTS=1", bin, "info", "--installed", "--json=v2"})
			brewItem = brew(value, reason)
			break
		}
	}
	r.Items = append(r.Items, brewItem)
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

var safeName = regexp.MustCompile(`^[\p{L}\p{N} ._()+@-]{1,64}$`)

// Only the executable name and a location class reach the report: full paths reveal the user name.
func processes(value, reason string, self int) Item {
	item := Item{"processes", "Процеси з ненадійних розташувань", unknown, medium, "Перевірте походження програм у «Моніторингу активності». Це ознака для перевірки, а не доказ зараження."}
	if reason != "" {
		item.Note = reason + ". " + item.Note
		return item
	}
	if value == "" {
		return item
	}
	var found []string
	for line := range strings.Lines(value) {
		pidText, exe, ok := strings.Cut(strings.TrimSpace(line), " ")
		pid, err := strconv.Atoi(pidText)
		if !ok || err != nil || pid <= 0 {
			return item
		}
		exe = strings.TrimSpace(exe)
		if pid == self || !strings.HasPrefix(exe, "/") {
			continue
		}
		place := location(exe)
		if place == "" {
			continue
		}
		if label := shown(exe[strings.LastIndex(exe, "/")+1:]) + " (" + place + ")"; !slices.Contains(found, label) {
			found = append(found, label)
		}
	}
	if len(found) == 0 {
		item.State = pass
		item.Priority = "—"
		item.Note = "Процесів із тимчасових, спільних і прихованих папок чи «Завантажень» не знайдено."
		return item
	}
	item.State = fail
	item.Note = fmt.Sprintf("Знайдено %s. %s", list(found), item.Note)
	return item
}

func location(exe string) string {
	parts := strings.Split(exe, "/")
	switch {
	case strings.HasPrefix(parts[len(parts)-1], "."):
		return "прихований файл"
	case slices.ContainsFunc([]string{"/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/var/folders/", "/private/var/folders/"}, func(p string) bool { return strings.HasPrefix(exe, p) }):
		return "тимчасова папка"
	case strings.HasPrefix(exe, "/Users/Shared/"):
		return "спільна папка"
	case len(parts) > 4 && parts[1] == "Users" && parts[3] == "Downloads":
		return "Завантаження"
	}
	// Developer tools live in dot folders of the home directory, so only Library is checked.
	if _, rest, ok := strings.Cut(exe, "/Library/"); ok && strings.Contains("/"+rest, "/.") {
		return "прихована папка"
	}
	return ""
}

func shown(name string) string {
	if !safeName.MatchString(name) {
		return "назву приховано"
	}
	return name
}

// list gives the count and at most five labels.
func list(labels []string) string {
	text := fmt.Sprintf("%d: %s", len(labels), strings.Join(labels[:min(len(labels), 5)], ", "))
	if len(labels) > 5 {
		text += fmt.Sprintf(" та ще %d", len(labels)-5)
	}
	return text
}

// Signer names stay out of the report: only the signature kind is evidence.
func apps(ctx context.Context, run func(context.Context, []string) (string, string), dirs ...string) Item {
	item := Item{"apps", "Підписи встановлених програм", unknown, medium, "Перевірте походження цих програм. Віддавайте перевагу версіям, підписаним розробником і нотаризованим Apple."}
	var found []string
	checked, failed := 0, 0
	for _, dir := range dirs {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			name, ok := strings.CutSuffix(e.Name(), ".app")
			if !ok {
				continue
			}
			checked++
			value, reason := run(ctx, []string{"/usr/bin/codesign", "-dvv", filepath.Join(dir, e.Name())})
			lines := strings.Split(value, "\n")
			switch {
			case reason != "":
				failed++
			case slices.Contains(lines, "Signature=adhoc"):
				found = append(found, shown(name)+" (ad-hoc)")
			case strings.HasSuffix(value, "code object is not signed at all"):
				found = append(found, shown(name)+" (без підпису)")
			case slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, "Authority=") }):
			default:
				failed++
			}
		}
	}
	unchecked := ""
	if failed > 0 {
		unchecked = fmt.Sprintf("Не вдалося перевірити — %d. ", failed)
	}
	switch {
	case len(found) > 0:
		item.State = fail
		item.Note = fmt.Sprintf("Без підпису розробника знайдено %s. %s%s", list(found), unchecked, item.Note)
	case checked == 0:
		item.Note = "Програм не знайдено. " + item.Note
	case failed > 0:
		item.Note = unchecked + item.Note
	default:
		item.State = pass
		item.Priority = "—"
		item.Note = fmt.Sprintf("Усі %d програм підписано розробником.", checked)
	}
	return item
}

type brewState struct {
	Outdated   bool `json:"outdated"`
	Deprecated bool `json:"deprecated"`
	Disabled   bool `json:"disabled"`
}

func brew(value, reason string) Item {
	item := Item{"brew", "Пакети Homebrew", unknown, medium, "Виконайте brew update і brew upgrade. Пакети без підтримки замініть або видаліть. Дані — з останнього brew update."}
	if reason != "" {
		item.Note = reason + ". " + item.Note
		return item
	}
	var data struct {
		Formulae []struct {
			Name string `json:"name"`
			brewState
		} `json:"formulae"`
		Casks []struct {
			Token string `json:"token"`
			brewState
		} `json:"casks"`
	}
	if json.Unmarshal([]byte(value), &data) != nil || data.Formulae == nil || data.Casks == nil {
		return item
	}
	var outdated, unsupported []string
	add := func(name string, s brewState) {
		if s.Deprecated || s.Disabled {
			unsupported = append(unsupported, shown(name))
		} else if s.Outdated {
			outdated = append(outdated, shown(name))
		}
	}
	for _, f := range data.Formulae {
		add(f.Name, f.brewState)
	}
	for _, c := range data.Casks {
		add(c.Token, c.brewState)
	}
	if len(outdated)+len(unsupported) == 0 {
		item.State = pass
		item.Priority = "—"
		item.Note = "Оновлень і пакетів без підтримки немає. Дані — з останнього brew update."
		return item
	}
	var parts []string
	if len(outdated) > 0 {
		parts = append(parts, "Потребують оновлення — "+list(outdated)+".")
	}
	if len(unsupported) > 0 {
		parts = append(parts, "Без підтримки в Homebrew — "+list(unsupported)+".")
	}
	item.State = fail
	item.Note = strings.Join(append(parts, item.Note), " ")
	return item
}
