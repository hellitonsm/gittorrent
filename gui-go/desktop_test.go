package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

func TestDashboardRendersSelectionAndFilters(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	a.Settings().SetTheme(swarmTheme{})
	w := a.NewWindow("GitTorrent")
	defer w.Close()
	d := newDesktop(a, w, backend{})
	defer d.cancel()
	w.SetContent(d.build())
	w.Resize(fyne.NewSize(1440, 900))
	w.Show()
	root := t.TempDir()
	hash := strings.Repeat("a", 64)
	r := repository{Path: filepath.Join(root, "meu-projeto"), Status: repoStatus{Address: strings.Repeat("a", 56) + ".p2pgit", Head: hash}, Commit: commitRecord{Message: "Criar interface nativa em Go", Timestamp: time.Now().Unix(), Author: strings.Repeat("b", 64), Files: map[string]string{"main.go": "package main", "README.md": "GitTorrent"}}}
	if err := os.MkdirAll(filepath.Join(r.Path, ".p2pgit"), 0700); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(r.Commit)
	if err := os.WriteFile(filepath.Join(r.Path, ".p2pgit", "commit_"+hash+".json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	d.add(r)
	fork := r
	fork.Path = filepath.Join(root, "meu-fork")
	fork.Status.Upstream = r.Status.Address
	d.add(fork)
	d.table.Select(widget.TableCellID{Row: 0, Col: 0})
	if d.selected != r.Path {
		t.Fatalf("seleção incorreta: %s", d.selected)
	}
	d.filter = "fork"
	if len(d.visible()) != 1 || d.visible()[0].Path != fork.Path {
		t.Fatal("filtro de forks incorreto")
	}
	d.filter = "local"
	if len(d.visible()) != 1 || d.visible()[0].Path != r.Path {
		t.Fatal("filtro local incorreto")
	}
	d.filter = ""
	d.selected = r.Path
	d.renderDetails()
	d.table.Refresh()
	d.secret = []byte("senha temporária")
	d.clearSecret()
	if len(d.secret) != 0 {
		t.Fatal("senha mantida após bloqueio")
	}
	// Optional software rendering lets layout be reviewed without a desktop session.
	if out := os.Getenv("GITTORRENT_PREVIEW"); out != "" {
		image := w.Canvas().Capture()
		file, err := os.Create(out)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if err := png.Encode(file, image); err != nil {
			t.Fatal(err)
		}
		d.profile = profileStatus{Path: "~/.p2pgit/desktop/profile.json"}
		d.identityDialog()
		setup, err := os.Create(strings.TrimSuffix(out, ".png") + "-setup.png")
		if err != nil {
			t.Fatal(err)
		}
		defer setup.Close()
		if err := png.Encode(setup, w.Canvas().Capture()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBackendRejectsMissingExplicitPath(t *testing.T) {
	if _, err := resolveBackend(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("esperado erro de binário ausente")
	}
}

func TestGoClientUsesEncryptedRustProfile(t *testing.T) {
	path := os.Getenv("GITTORRENT_TEST_BACKEND")
	if path == "" {
		t.Skip("defina GITTORRENT_TEST_BACKEND para o teste de integração")
	}
	b := backend{path}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	ctx := context.Background()
	password := []byte("senha de teste")
	words, err := b.words(ctx, nil, "generate")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := recoveryPayload(words, password)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(words)
	defer clear(payload)
	if _, err := b.run(ctx, "", payload, "profile", "restore", "--raw"); err != nil {
		t.Fatal(err)
	}
	profile, err := b.profile(ctx)
	if err != nil || !profile.Exists || !profile.Encrypted {
		t.Fatalf("perfil incorreto: %+v %v", profile, err)
	}
	repo := filepath.Join(home, "original")
	if _, err := b.run(ctx, "", password, "new", "--", repo); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("versão inicial"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := b.run(ctx, repo, []byte("senha incorreta"), "commit", "-m", "negado"); err == nil {
		t.Fatal("assinatura aceitou senha incorreta")
	}
	if _, err := os.Stat(filepath.Join(repo, ".p2pgit", "HEAD")); !os.IsNotExist(err) {
		t.Fatal("HEAD alterado na falha de senha")
	}
	if _, err := b.run(ctx, repo, password, "commit", "-m", "inicial"); err != nil {
		t.Fatal(err)
	}
	original, err := b.load(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	forkPath := filepath.Join(home, "fork")
	if _, err := b.run(ctx, "", password, "fork", "--out", forkPath, "--", repo); err != nil {
		t.Fatal(err)
	}
	fork, err := b.load(ctx, forkPath)
	if err != nil {
		t.Fatal(err)
	}
	if fork.Status.Head == original.Status.Head || fork.Commit.Parent != original.Status.Head || fork.Status.Address == original.Status.Address || fork.Status.Upstream != original.Status.Address {
		t.Fatalf("fork incorreto: %+v", fork.Status)
	}
	raw, err := os.ReadFile(profile.Path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "\"seed\"") {
		t.Fatal("perfil gravou seed em texto claro")
	}
}

func TestOnboardingShowsWordsBeforeProtectionAndClearsOnClose(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	a.Settings().SetTheme(swarmTheme{})
	window := a.NewWindow("Configuração inicial")
	defer window.Close()
	d := newDesktop(a, window, backend{})
	defer d.cancel()
	window.SetContent(d.build())
	window.Resize(fyne.NewSize(1440, 900))
	window.Show()
	d.profile = profileStatus{Path: "~/.p2pgit/desktop/profile.json"}
	d.identityDialog()
	wizard := d.setup
	if wizard == nil {
		t.Fatal("primeiro acesso precisa abrir a introdução")
	}
	if len(wizard.words) != 0 {
		t.Fatal("a introdução não deve persistir ou gerar a chave automaticamente")
	}
	// Public BIP-39 zero-entropy fixture, never a user's recovery phrase.
	wizard.words = []byte(strings.Repeat("abandon ", 23) + "art")
	wizard.showWords()
	if len(wizard.wordLabels) != 24 {
		t.Fatal("as 24 palavras precisam ficar visíveis")
	}
	labels := append([]*widget.Label(nil), wizard.wordLabels...)
	retained := wizard.words
	if out := os.Getenv("GITTORRENT_PREVIEW"); out != "" {
		saveScreenshot(t, window, strings.TrimSuffix(out, ".png")+"-words.png")
	}
	wizard.protection()
	if wizard.password.Disabled() {
		t.Fatal("criptografia deve vir habilitada")
	}
	wizard.password.SetText("senha transitória")
	if out := os.Getenv("GITTORRENT_PREVIEW"); out != "" {
		saveScreenshot(t, window, strings.TrimSuffix(out, ".png")+"-protection.png")
	}
	wizard.popup.Hide()
	if d.setup != nil || wizard.password.Text != "" {
		t.Fatal("assistente não limpou a senha ao fechar")
	}
	for _, value := range retained {
		if value != 0 {
			t.Fatal("palavras mantidas em memória após fechar")
		}
	}
	for _, label := range labels {
		if label.Text != "" {
			t.Fatal("palavras mantidas em widgets após fechar")
		}
	}
	if strings.Contains(d.logText, "abandon") {
		t.Fatal("palavras expostas no log")
	}
}

func saveScreenshot(t *testing.T, window fyne.Window, path string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := png.Encode(file, window.Canvas().Capture()); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryPayloadKeepsPasswordIndependentFromMnemonic(t *testing.T) {
	words := []byte(strings.Repeat("abandon ", 23) + "art")
	password := []byte("senha local \"é\\")
	framed, err := recoveryPayload(words, password)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(framed)
	length := int(binary.BigEndian.Uint16(framed))
	if length != len(password) || !bytes.Equal(framed[2:2+length], password) || !bytes.Equal(framed[2+length:], words) {
		t.Fatal("a senha ou as palavras foram alteradas")
	}
	if _, err := recoveryPayload(words, nil); err == nil {
		t.Fatal("restauração aceitou uma senha vazia")
	}
}
func TestDesktopWipesPasswordBuffersOnReplacementAndLock(t *testing.T) {
	first := []byte("first disposable password")
	second := []byte("replacement disposable password")
	d := &desktop{secret: first}
	d.replaceSecret(second)
	if !bytes.Equal(first, make([]byte, len(first))) {
		t.Fatal("o buffer anterior manteve bytes da senha")
	}
	d.clearSecret()
	if d.secret != nil || !bytes.Equal(second, make([]byte, len(second))) {
		t.Fatal("o bloqueio não zerou o buffer da senha")
	}
}
