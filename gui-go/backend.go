package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type backend struct{ binary string }
type profileStatus struct {
	Exists    bool   `json:"exists"`
	Encrypted bool   `json:"encrypted"`
	Path      string `json:"path"`
}
type repoStatus struct {
	Address  string `json:"address"`
	Head     string `json:"head"`
	Upstream string `json:"upstream"`
}
type commitRecord struct {
	Parent    string            `json:"parent_hash"`
	Message   string            `json:"message"`
	Timestamp int64             `json:"timestamp"`
	Files     map[string]string `json:"files"`
	Author    string            `json:"author_pubkey"`
}
type repository struct {
	Path   string
	Status repoStatus
	Commit commitRecord
	Error  string
}

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func resolveBackend(explicit string) (string, error) {
	if explicit != "" {
		path, err := exec.LookPath(explicit)
		if err != nil {
			return "", fmt.Errorf("binário GitTorrent indisponível: %w", err)
		}
		return filepath.Abs(path)
	}
	name := "git_torrent"
	if os.PathSeparator == '\\' {
		name += ".exe"
	}
	executable, _ := os.Executable()
	cwd, _ := os.Getwd()
	for _, base := range []string{filepath.Dir(executable), cwd, filepath.Dir(cwd)} {
		for _, relative := range []string{name, filepath.Join("target", "debug", name), filepath.Join("target", "release", name)} {
			candidate := filepath.Join(base, relative)
			if path, err := exec.LookPath(candidate); err == nil {
				return filepath.Abs(path)
			}
		}
	}
	if path, err := exec.LookPath(name); err == nil {
		return filepath.Abs(path)
	}
	return "", fmt.Errorf("compile o backend com 'cargo build --features network' e abra a GUI novamente, ou passe --backend /caminho/git_torrent")
}

func (b backend) run(ctx context.Context, dir string, secret []byte, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, b.binary, args...)
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(secret)
	output, err := cmd.CombinedOutput()
	text := strings.TrimSpace(ansi.ReplaceAllString(string(output), ""))
	if err != nil {
		if ctx.Err() != nil {
			return text, fmt.Errorf("operação interrompida: %w", ctx.Err())
		}
		return text, fmt.Errorf("%s\n%w", text, err)
	}
	return text, nil
}

func (b backend) profile(ctx context.Context) (profileStatus, error) {
	output, err := b.run(ctx, "", nil, "profile", "status")
	var status profileStatus
	if err == nil {
		err = json.Unmarshal([]byte(output), &status)
	}
	return status, err
}

func (b backend) load(ctx context.Context, path string) (repository, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return repository{}, err
	}
	r := repository{Path: path}
	output, err := b.run(ctx, path, nil, "status", "--json")
	if err != nil {
		return r, err
	}
	if err = json.Unmarshal([]byte(output), &r.Status); err != nil {
		return r, err
	}
	if r.Status.Head != "" {
		// The hash is used as a filename. Reject corrupt metadata before joining paths.
		if len(r.Status.Head) != 64 || strings.Trim(r.Status.Head, "0123456789abcdefABCDEF") != "" {
			return r, fmt.Errorf("HEAD inválido em %s", path)
		}
		data, err := os.ReadFile(filepath.Join(path, ".p2pgit", "commit_"+r.Status.Head+".json"))
		if err != nil {
			return r, err
		}
		if err := json.Unmarshal(data, &r.Commit); err != nil {
			return r, err
		}
	}
	return r, nil
}

func short(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}
func (r repository) state() string {
	if r.Error != "" {
		return "Indisponível"
	}
	if r.Status.Head == "" {
		return "Sem commits"
	}
	if r.Status.Upstream != "" {
		return "Fork local"
	}
	return "Local"
}
