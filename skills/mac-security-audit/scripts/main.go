package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
)

func main() {
	if err := runCLI(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runCLI(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("audit", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	profile := flags.String("profile", "developer", "basic, developer, strict")
	format := flags.String("format", "markdown", "markdown, json, html")
	idle := flags.Int("idle-minutes", 0, "поріг бездіяльності у хвилинах")
	output := flags.String("output", "", "новий файл звіту")
	history := flags.String("previous", "", "попередній звіт JSON")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		flags.SetOutput(out)
		flags.PrintDefaults()
		return nil
	}
	if err != nil || flags.NArg() != 0 || !slices.Contains([]string{"basic", "developer", "strict"}, *profile) || !slices.Contains([]string{"markdown", "json", "html"}, *format) || *idle < 0 || *idle > 1440 {
		return errors.New("некоректні параметри. Використайте -help")
	}
	if *idle == 0 {
		*idle = 5
		if *profile == "strict" {
			*idle = 2
		}
	}
	if runtime.GOOS != "darwin" {
		return errors.New("перевірка доступна лише в macOS")
	}
	var old Report
	if *history != "" {
		old, err = previous(*history)
		if err != nil {
			return err
		}
	}
	r := audit(ctx, *profile, *idle, read)
	if *history != "" {
		if err := r.compare(old); err != nil {
			return err
		}
	}
	data, err := render(r, *format)
	if err != nil {
		return errors.New("не вдалося сформувати звіт")
	}
	if *output != "" {
		return save(*output, data)
	}
	if _, err := out.Write(data); err != nil {
		return errors.New("не вдалося вивести звіт")
	}
	return nil
}
