package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type backend struct{ binary string }
type profileStatus struct {
	Exists    bool   `json:"exists"`
	Encrypted bool   `json:"encrypted"`
	Path      string `json:"path"`
}
type repoStatus struct {
	Address        string `json:"address"`
	Head           string `json:"head"`
	Upstream       string `json:"upstream"`
	OriginVerified bool   `json:"origin_verified"`
}
type commitRecord struct {
	Parent       string            `json:"parent_hash"`
	MergeParents []string          `json:"merge_parents"`
	Message      string            `json:"message"`
	Timestamp    int64             `json:"timestamp"`
	Files        map[string]string `json:"files"`
	Author       string            `json:"author_pubkey"`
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
		if len(r.Status.Head) != 64 || strings.Trim(r.Status.Head, "0123456789abcdef") != "" {
			return r, fmt.Errorf("HEAD inválido em %s", path)
		}
		// Revalidate via backend; do not trust data that could change after `status`.
		if _, err := b.run(ctx, path, nil, "show", r.Status.Head); err != nil {
			return r, err
		}
		if _, err := b.run(ctx, path, nil, "log"); err != nil {
			return r, err
		}
		if _, err := b.run(ctx, path, nil, "verify", path, "--chain"); err != nil {
			return r, err
		}
		commitPath := filepath.Join(path, ".p2pgit", "commit_"+r.Status.Head+".json")
		if info, err := os.Lstat(commitPath); err != nil {
			return r, err
		} else if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return r, fmt.Errorf("commit não é arquivo regular: %s", commitPath)
		}
		data, err := readCommitFile(commitPath)
		if err != nil {
			return r, err
		}
		if err := json.Unmarshal(data, &r.Commit); err != nil {
			return r, err
		}
	}
	return r, nil
}

func readCommitFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("commit não é arquivo regular: %s", path)
	}
	file, err := openFileNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if opened, err := file.Stat(); err != nil {
		return nil, err
	} else if !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("commit abriu arquivo não regular: %s", path)
	}
	return io.ReadAll(file)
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

// Mnemonics travel only over private pipes. Callers must never append these
// responses or input payloads to the activity log or application preferences.
func (b backend) words(ctx context.Context, input []byte, command string) ([]byte, error) {
	output, err := b.run(ctx, "", input, "profile", command)
	if err != nil {
		return nil, err
	}
	var response struct {
		Mnemonic string `json:"mnemonic"`
	}
	if err := json.Unmarshal([]byte(output), &response); err != nil {
		return nil, fmt.Errorf("resposta de recuperação inválida")
	}
	if len(strings.Fields(response.Mnemonic)) != 24 {
		return nil, fmt.Errorf("esperadas 24 palavras de recuperação")
	}
	return []byte(response.Mnemonic), nil
}

// secretBytes implements json.Marshaler without converting secrets to string.
type secretBytes []byte

func (s secretBytes) MarshalJSON() ([]byte, error) {
	return appendJSONString(nil, s), nil
}

func appendJSONString(dst, src []byte) []byte {
	dst = append(dst, '"')
	for len(src) > 0 {
		r, size := utf8.DecodeRune(src)
		if r == utf8.RuneError && size == 1 {
			dst = append(dst, `\ufffd`...)
			src = src[size:]
			continue
		}
		switch r {
		case '"', '\\':
			dst = append(dst, '\\', byte(r))
		case '\b':
			dst = append(dst, `\b`...)
		case '\f':
			dst = append(dst, `\f`...)
		case '\n':
			dst = append(dst, `\n`...)
		case '\r':
			dst = append(dst, `\r`...)
		case '\t':
			dst = append(dst, `\t`...)
		default:
			if r < 0x20 {
				dst = append(dst, `\u00`...)
				dst = strconv.AppendUint(dst, uint64(r), 16)
				if r < 0x10 {
					// AppendUint emits one hex digit; JSON \u00 needs two.
					// Rebuild the suffix with a leading zero.
					dst = dst[:len(dst)-1]
					dst = append(dst, '0', "0123456789abcdef"[r])
				}
			} else {
				dst = append(dst, src[:size]...)
			}
		}
		src = src[size:]
	}
	return append(dst, '"')
}

func recoveryPayload(words, password []byte, encrypt bool) ([]byte, error) {
	var protection *secretBytes
	if encrypt {
		p := secretBytes(password)
		protection = &p
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(struct {
		Mnemonic secretBytes  `json:"mnemonic"`
		Password *secretBytes `json:"password"`
	}{secretBytes(words), protection})
	if err != nil {
		clear(buf.Bytes())
		return nil, err
	}
	out := append([]byte(nil), buf.Bytes()...)
	clear(buf.Bytes())
	return out, nil
}
