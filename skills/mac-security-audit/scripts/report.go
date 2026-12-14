package main

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"html/template"
	"io"
	"os"
	"slices"
	"strings"
)

type Source struct{ Name, URL string }

var sources = []Source{
	{"Версії macOS", "https://support.apple.com/en-gb/109033"},
	{"Фонові оновлення", "https://support.apple.com/en-gb/101591"},
	{"Покращення безпеки", "https://support.apple.com/en-us/102657"},
	{"Блокування", "https://support.apple.com/en-am/guide/mac-help/mh11784/27/mac/27"},
	{"Дозволи", "https://support.apple.com/en-us/149699"},
	{"Time Machine", "https://support.apple.com/guide/mac-help/about-the-time-machine-backup-password-mh35720/mac"},
	{"Спільний доступ", "https://support.apple.com/en-ae/guide/mac-help/mchl26e04309/27/mac/27"},
	{"Термінал", "https://support.apple.com/en-us/127377"},
}

func (r *Report) summarize() {
	rank := func(i Item) int {
		switch i.State {
		case fail:
			if i.Priority == high {
				return 0
			}
			return 1
		case unknown:
			return 2
		case pass:
			return 3
		case manual:
			return 4
		default:
			return 5
		}
	}
	var totals [6]int
	for _, i := range r.Items {
		totals[rank(i)]++
	}
	slices.SortStableFunc(r.Items, func(a, b Item) int { return rank(a) - rank(b) })
	r.Summary = fmt.Sprintf("Відповідають — %d · Відхилення високого пріоритету — %d · Середнього — %d · Не перевірено — %d · Вручну — %d · Не підтримується — %d", totals[3], totals[0], totals[1], totals[2], totals[4], totals[5])
}

func previous(path string) (Report, error) {
	const limit = 1 << 20
	invalid := errors.New("потрібен звичайний локальний файл звіту JSON до 1 МіБ")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return Report{}, invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return Report{}, invalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	closeErr := f.Close()
	var r Report
	if closeErr != nil || err != nil || len(data) > limit || json.Unmarshal(data, &r) != nil || r.Schema != 1 || len(r.Items) == 0 {
		return Report{}, invalid
	}
	return r, nil
}

// History supplies states only. Never copy labels, recommendations or URLs from a file.
func (r *Report) compare(old Report) error {
	if old.Profile != r.Profile || old.IdleMinutes != r.IdleMinutes {
		return errors.New("для порівняння потрібні однакові профілі та пороги бездіяльності")
	}
	invalid := errors.New("попередній звіт містить несумісні перевірки або стани")
	states := map[string]string{}
	if len(old.Items) != len(r.Items) {
		return invalid
	}
	for _, i := range old.Items {
		if states[i.ID] != "" || !slices.Contains([]string{pass, fail, manual, unknown, unsupported}, i.State) {
			return invalid
		}
		states[i.ID] = i.State
	}
	for _, i := range r.Items {
		from := states[i.ID]
		if from == "" {
			return invalid
		}
		if from == i.State {
			continue
		}
		if from == pass && i.State == fail {
			r.New++
		}
		if from == fail && i.State == pass {
			r.Fixed++
		}
		r.Changes = append(r.Changes, fmt.Sprintf("%s — %s → %s", i.Name, from, i.State))
	}
	r.Compared = true
	return nil
}

func save(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("не вдалося створити файл звіту. Перевірте каталог і виберіть нове ім’я")
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		return errors.New("запис звіту не завершено. Файл може бути неповним")
	}
	return nil
}

const page = `<!doctype html><html lang="uk"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Звіт про безпеку Mac</title>
<style>body{max-width:70rem;margin:auto;padding:2rem;font:16px/1.5 system-ui;color:#183443}table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:.65rem;border-bottom:1px solid #ccd8df}th{background:#17394b;color:white}tr[data-state="Відхилення"]{background:#ffefdf}tr[data-state="Не перевірено"]{background:#fff9dc}a{color:#00665b}section{overflow:auto}strong{display:block;padding:1rem;background:#e4f3f2}</style>
<h1>Звіт про безпеку Mac</h1><p>{{.Meta}}</p><strong>{{.Summary}}</strong><p>{{.Scope}}</p>
{{if .Compared}}<h2>Зміни станів</h2><p>Виправлено — {{.Fixed}} · Нові відхилення — {{.New}}</p>{{range .Changes}}<p>{{.}}</p>{{else}}Без змін.{{end}}{{end}}
<section><table><thead><tr><th>Налаштування</th><th>Стан</th><th>Пріоритет</th><th>Пояснення</th></tr></thead>
<tbody>{{range .Items}}<tr data-state="{{.State}}"><td>{{.Name}}</td><td>{{.State}}</td><td>{{.Priority}}</td><td>{{.Note}}</td></tr>{{end}}</tbody></table></section>
<h2>Довідка Apple</h2>{{range .Sources}}<p><a href="{{.URL}}">{{.Name}}</a></p>{{end}}</html>`

func (r Report) Meta() string {
	return fmt.Sprintf("macOS %s · %s · %s · Профіль %s · Поріг бездіяльності %d хв", r.Version, r.Arch, r.Date, r.Profile, r.IdleMinutes)
}

func render(r Report, format string) ([]byte, error) {
	var b bytes.Buffer
	switch format {
	case "json":
		return json.Marshal(r)
	case "html":
		tmpl, err := template.New("audit").Parse(page)
		if err != nil {
			return nil, err
		}
		err = tmpl.Execute(&b, r)
		return b.Bytes(), err
	case "markdown":
		fmt.Fprintf(&b, "# Звіт про безпеку Mac\n\n%s\n\n**%s**\n\n%s\n\n", r.Meta(), r.Summary, r.Scope)
		if r.Compared {
			fmt.Fprintf(&b, "## Зміни станів\n\nВиправлено — %d · Нові відхилення — %d\n\n", r.Fixed, r.New)
			if len(r.Changes) == 0 {
				b.WriteString("Без змін.\n")
			} else {
				b.WriteString("- " + strings.Join(r.Changes, "\n- ") + "\n")
			}
			b.WriteString("\n")
		}
		b.WriteString("| Налаштування | Стан | Пріоритет | Пояснення |\n|---|---|---|---|\n")
		for _, i := range r.Items {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", i.Name, i.State, i.Priority, i.Note)
		}
		b.WriteString("\n## Довідка Apple\n\n")
		for _, s := range r.Sources {
			fmt.Fprintf(&b, "- [%s](%s)\n", s.Name, s.URL)
		}
		return b.Bytes(), nil
	default:
		return nil, errors.New("невідомий формат")
	}
}
