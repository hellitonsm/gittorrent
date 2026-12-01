package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
)

type onboarding struct {
	desktop           *desktop
	popup             *dialog.CustomDialog
	content           *fyne.Container
	words             []byte
	wordLabels        []*widget.Label
	password, confirm *widget.Entry
	recoveryInput     *widget.Entry
	closed            bool
}

func (d *desktop) onboardingDialog() {
	if d.setup != nil {
		return
	}
	w := &onboarding{desktop: d, content: container.NewVBox(), password: widget.NewPasswordEntry(), confirm: widget.NewPasswordEntry()}
	d.setup = w
	w.popup = dialog.NewCustom("Bem-vindo ao GitTorrent", "Fechar", container.NewVScroll(w.content), d.window)
	w.popup.SetOnClosed(func() {
		w.closed = true
		w.discardWords()
		w.password.SetText("")
		w.confirm.SetText("")
		if w.recoveryInput != nil {
			w.recoveryInput.SetText("")
		}
		d.setup = nil
	})
	w.welcome()
	w.popup.Resize(fyne.NewSize(820, 740))
	w.popup.Show()
}

func (w *onboarding) discardWords() {
	clear(w.words)
	w.words = nil
	for _, label := range w.wordLabels {
		label.SetText("")
	}
	w.wordLabels = nil
}
func (w *onboarding) page(step, heading string, objects ...fyne.CanvasObject) {
	w.content.Objects = []fyne.CanvasObject{caption(step), title(heading, 24, ink), widget.NewSeparator()}
	w.content.Objects = append(w.content.Objects, objects...)
	w.content.Refresh()
	if w.popup != nil {
		w.popup.Refresh()
	}
}
func primary(text string, action func()) *widget.Button {
	b := widget.NewButton(text, action)
	b.Importance = widget.HighImportance
	return b
}

func (w *onboarding) welcome() {
	w.page("Primeiro acesso · 1 de 4", "Seu código começa com sua identidade",
		caption("O GitTorrent usa uma chave principal nesta máquina para criar as identidades que assinam seus repositórios, commits e pull requests."),
		card(container.NewVBox(
			caption("Guarde as 24 palavras de recuperação. Elas permitem restaurar a mesma chave principal."),
			caption("Depois, escolha uma senha para criptografar o arquivo local da chave, se desejar."),
			caption("Você poderá salvar um backup no local que escolher. Preserve também a pasta .p2pgit de cada projeto para recuperar seus endereços."),
		)),
		primary("Gerar minha chave e as 24 palavras", func() {
			w.desktop.run("Gerando palavras de recuperação…", func(ctx context.Context) (func(), error) {
				words, err := w.desktop.backend.words(ctx, nil, "generate")
				return func() {
					if w.closed {
						clear(words)
						return
					}
					w.discardWords()
					w.words = words
					w.showWords()
				}, err
			})
		}),
		widget.NewButton("Já tenho minhas 24 palavras", w.restoreWords),
	)
}

func (w *onboarding) restoreWords() {
	field := widget.NewMultiLineEntry()
	w.recoveryInput = field
	field.SetPlaceHolder("Cole suas 24 palavras na ordem original")
	field.SetMinRowsVisible(4)
	w.page("Recuperar identidade", "Restaure sua chave principal",
		caption("Informe as 24 palavras de recuperação do GitTorrent. Depois você poderá escolher uma nova senha para o arquivo local."), field,
		primary("Verificar palavras", func() {
			if w.desktop.busy {
				return
			}
			words := []byte(field.Text)
			payload, err := recoveryPayload(words, nil, false)
			clear(words)
			if err != nil {
				dialog.ShowError(err, w.desktop.window)
				return
			}
			field.SetText("")
			w.desktop.run("Verificando palavras de recuperação…", func(ctx context.Context) (func(), error) {
				defer clear(payload)
				normalized, err := w.desktop.backend.words(ctx, payload, "check-words")
				return func() {
					if w.closed {
						clear(normalized)
						return
					}
					w.discardWords()
					w.words = normalized
					w.showWords()
				}, err
			})
		}), widget.NewButton("Voltar", w.welcome),
	)
}

func wordGrid(words []byte) (fyne.CanvasObject, []*widget.Label) {
	grid := container.NewGridWithColumns(4)
	labels := []*widget.Label{}
	for i, word := range bytes.Fields(words) {
		// Fyne labels require string; keep the source []byte and clear it when closing.
		label := widget.NewLabel(fmt.Sprintf("%02d  %s", i+1, word))
		label.TextStyle = fyne.TextStyle{Monospace: true}
		labels = append(labels, label)
		grid.Add(card(label))
	}
	return grid, labels
}
func (w *onboarding) showWords() {
	grid, labels := wordGrid(w.words)
	w.wordLabels = append(w.wordLabels, labels...)
	w.page("Palavras de recuperação · 2 de 4", "Esta é sua chave em 24 palavras",
		caption("Anote ou salve estas palavras, na ordem mostrada. Quem tiver acesso a elas poderá restaurar sua chave e assinar por você."),
		grid,
		caption("O arquivo das palavras contém a chave sem criptografia. Guarde uma cópia privada e offline."),
		container.NewHBox(widget.NewButton("Salvar palavras em arquivo…", func() { w.desktop.exportIdentityDialog(w.words) }), primary("Continuar para a proteção", w.protection)),
	)
}
func (w *onboarding) protection() {
	encrypt := true
	check := widget.NewCheck("Criptografar a chave nesta máquina com uma senha", func(enabled bool) {
		encrypt = enabled
		if enabled {
			w.password.Enable()
			w.confirm.Enable()
		} else {
			w.password.Disable()
			w.confirm.Disable()
		}
	})
	check.SetChecked(true)
	w.password.SetPlaceHolder("Escolha uma senha")
	w.confirm.SetPlaceHolder("Repita a senha")
	errorLabel := caption("")
	w.page("Proteção local · 3 de 4", "Como deseja salvar sua chave?",
		caption("A senha protege o arquivo local. As 24 palavras continuam permitindo recuperar a chave, mesmo se você esquecer a senha."), check,
		widget.NewForm(widget.NewFormItem("Senha", w.password), widget.NewFormItem("Confirmar senha", w.confirm)),
		caption("Se desativar a criptografia, a chave será salva com as permissões privadas do sistema."), errorLabel,
		container.NewHBox(widget.NewButton("Voltar às palavras", w.showWords), primary("Salvar chave nesta máquina", func() {
			if w.desktop.busy {
				return
			}
			if encrypt && (w.password.Text == "" || w.password.Text != w.confirm.Text) {
				errorLabel.SetText("Preencha as duas senhas com o mesmo valor.")
				return
			}
			secret := []byte(w.password.Text)
			if !encrypt {
				clear(secret)
				secret = nil
			}
			payload, err := recoveryPayload(w.words, secret, encrypt)
			if err != nil {
				clear(secret)
				dialog.ShowError(err, w.desktop.window)
				return
			}
			w.password.SetText("")
			w.confirm.SetText("")
			w.desktop.run("Salvando chave principal…", func(ctx context.Context) (func(), error) {
				defer clear(payload)
				_, err := w.desktop.backend.run(ctx, "", payload, "profile", "restore")
				if err != nil {
					clear(secret)
					return nil, err
				}
				status, err := w.desktop.backend.profile(ctx)
				if err != nil {
					clear(secret)
					return nil, err
				}
				return func() {
					d := w.desktop
					d.clearSecret()
					d.secret = secret
					d.profile = status
					d.unlocked = true
					d.updateIdentity()
					w.discardWords()
					if !w.closed {
						w.complete()
					}
				}, nil
			})
		})),
	)
}
func (w *onboarding) complete() {
	protection := "A chave local está protegida pelas permissões do sistema."
	if w.desktop.profile.Encrypted {
		protection = "A chave local está criptografada com sua senha."
	}
	w.page("Configuração concluída · 4 de 4", "Sua identidade está pronta",
		caption(protection), card(caption(w.desktop.profile.Path)),
		caption("Salve uma cópia do arquivo da chave para backup. A exportação preserva a opção de criptografia que você escolheu."),
		widget.NewButton("Salvar arquivo da chave em outro local…", func() { w.desktop.exportIdentityDialog(nil) }),
		primary("Concluir e abrir meus repositórios", w.popup.Hide),
	)
}

func (d *desktop) exportIdentityDialog(words []byte) {
	snapshot := append([]byte(nil), words...)
	exportingWords := len(snapshot) > 0
	heading := "Salvar arquivo da chave"
	name := "gittorrent-chave.json"
	explanation := "A cópia preserva a criptografia do arquivo local. Escolha uma pasta fora dos seus repositórios."
	if exportingWords {
		heading = "Salvar palavras de recuperação"
		name = "gittorrent-recuperacao.txt"
		explanation = "Este arquivo contém sua chave sem criptografia. Salve em um local privado, preferencialmente offline, fora das pastas dos repositórios."
	}
	parent := widget.NewEntry()
	home, err := os.UserHomeDir()
	if err != nil {
		home = filepath.Dir(d.profile.Path)
	}
	parent.SetText(home)
	filename := widget.NewEntry()
	filename.SetText(name)
	browse := widget.NewButton("Escolher pasta…", func() {
		dialog.ShowFolderOpen(func(uri fyne.ListableURI, err error) {
			if err != nil {
				dialog.ShowError(err, d.window)
			} else if uri != nil {
				parent.SetText(uri.Path())
			}
		}, d.window)
	})
	var popup *dialog.CustomDialog
	save := primary("Salvar arquivo", func() {
		if d.busy {
			return
		}
		part := strings.TrimSpace(filename.Text)
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "/\\") {
			dialog.ShowError(fmt.Errorf("informe apenas o nome do arquivo"), d.window)
			return
		}
		path, err := filepath.Abs(filepath.Join(parent.Text, part))
		if err != nil {
			dialog.ShowError(err, d.window)
			return
		}
		args := []string{"profile", "export", "--out", path}
		var payload []byte
		if exportingWords {
			args = []string{"profile", "save-words", "--out", path}
			payload, err = recoveryPayload(snapshot, nil, false)
			if err != nil {
				dialog.ShowError(err, d.window)
				return
			}
		}
		d.run("Salvando backup privado…", func(ctx context.Context) (func(), error) {
			defer clear(payload)
			_, err := d.backend.run(ctx, "", payload, args...)
			return func() { popup.Hide(); dialog.ShowInformation("Backup salvo", path, d.window) }, err
		})
	})
	popup = dialog.NewCustom(heading, "Cancelar", container.NewVBox(caption(explanation), widget.NewForm(widget.NewFormItem("Pasta", container.NewBorder(nil, nil, nil, browse, parent)), widget.NewFormItem("Nome do arquivo", filename)), save), d.window)
	popup.SetOnClosed(func() { clear(snapshot) })
	popup.Resize(fyne.NewSize(750, 330))
	popup.Show()
}

func (d *desktop) showRecoveryWords() {
	if !d.requireIdentity() || d.busy {
		return
	}
	d.run("Abrindo palavras de recuperação…", func(ctx context.Context) (func(), error) {
		words, err := d.backend.words(ctx, d.secret, "mnemonic")
		return func() {
			grid, labels := wordGrid(words)
			popup := dialog.NewCustom("Palavras de recuperação", "Fechar", container.NewVBox(caption("Estas palavras restauram sua chave principal. Guarde-as em local privado e preserve os metadados .p2pgit dos projetos."), grid, widget.NewButton("Salvar palavras em arquivo…", func() { d.exportIdentityDialog(words) })), d.window)
			popup.SetOnClosed(func() {
				clear(words)
				for _, label := range labels {
					label.SetText("")
				}
			})
			popup.Resize(fyne.NewSize(820, 550))
			popup.Show()
		}, err
	})
}
