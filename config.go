package main

import (
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lsongdev/chroxy/inspection"
	"github.com/lsongdev/chroxy/storage"
)

type config struct {
	webAddr, dataDir string
	dnsTargets       []string
	preview          int
	quota            int64
	retention        time.Duration
	typed            *typedConfig
}

func parse(args []string, stderr io.Writer) (config, error) {
	var c config
	var dnsTargets string
	var quotaMiB int64
	flags := flag.NewFlagSet("chroxy", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir, _ := os.UserConfigDir()
	if dir != "" {
		dir = filepath.Join(dir, "chroxy")
	}
	flags.StringVar(&c.webAddr, "web", "127.0.0.1:8890", "management loopback address, or off")
	flags.StringVar(&c.dataDir, "data", dir, "private capture directory (alias for -d)")
	flags.StringVar(&c.dataDir, "d", dir, "private capture directory containing optional config.yaml")
	flags.StringVar(&dnsTargets, "dns-targets", "", "subset of UDP destinations to inspect as DNS")
	flags.IntVar(&c.preview, "preview-bytes", 64<<10, "maximum saved preview bytes per direction")
	flags.Int64Var(&quotaMiB, "quota-mib", 512, "capture disk budget in MiB (minimum 16)")
	flags.DurationVar(&c.retention, "retention", 7*24*time.Hour, "capture retention duration")
	if err := flags.Parse(args); err != nil {
		return c, err
	}
	if flags.NArg() != 0 {
		return c, errors.New("unexpected positional arguments")
	}
	if c.dataDir == "" {
		return c, errors.New("data directory is required")
	}
	if strings.TrimSpace(dnsTargets) != "" {
		c.dnsTargets = strings.Split(dnsTargets, ",")
	}
	visited := make(map[string]bool)
	flags.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if err := applyTypedConfig(&c, &quotaMiB, visited); err != nil {
		return c, err
	}
	if quotaMiB < storage.MinQuota/(1<<20) || quotaMiB > 1<<20 {
		return c, errors.New("storage.quota-mib must be between 16 and 1048576")
	}
	if c.retention <= 0 {
		return c, errors.New("storage.max-age must be positive")
	}
	if c.preview < 0 || c.preview > inspection.MaxPreview {
		return c, errors.New("inspection.preview-bytes must be between 0 and 65536")
	}
	c.quota = quotaMiB << 20
	return c, c.typed.validate(c.webAddr, c.dnsTargets)
}

func setFromFile[T any](target, value *T, overridden bool) {
	if value != nil && !overridden {
		*target = *value
	}
}
