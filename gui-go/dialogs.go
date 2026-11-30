package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
)

func (d *desktop) identityDialog() {
	if d.busy {
		return
	}
	if d.unlocked && d.profile.Exists {
		protection := "Proteção pelas permissões do sistema"
		if d.profile.Encrypted {
			protection = "Criptografia AES-256-GCM · senha ativa"
		}
		text := caption(protection + "\n\n" + d.profile.Path + "\n\nGuarde uma cópia da chave principal e dos metadados dos repositórios. A senha fica em memória até bloquear ou fechar a janela.")
		lock := widget.NewButton("Bloquear identidade", func() {
			if d.busy {
				return
			}
			d.stopNode()
			d.clearSecret()
			d.unlocked = false
			d.updateIdentity()
			d.footer.SetText("Identidade bloqueada")
		})
		if !d.profile.Encrypted {
			lock.Disable()
		}
		popup := dialog.NewCustom("Identidade local", "Fechar", container.NewVBox(text, lock), d.window)
		popup.Resize(fyne.NewSize(620, 300))
		popup.Show()
		return
	}
	password := widget.NewPasswordEntry()
	password.SetPlaceHolder("Senha da chave principal")
	confirm := widget.NewPasswordEntry()
	confirm.SetPlaceHolder("Repita a senha")
	encrypted := true
	protect := widget.NewCheck("Criptografar a chave com senha", func(enabled bool) {
		encrypted = enabled
		if enabled {
			password.Enable()
			confirm.Enable()
		} else {
			password.Disable()
			confirm.Disable()
		}
	})
	protect.SetChecked(true)
	heading := "Desbloquear identidade"
	action := "Desbloquear"
	items := []*widget.FormItem{}
	if !d.profile.Exists {
		heading = "Configuração inicial"
		action = "Criar chave"
		items = append(items, widget.NewFormItem("Proteção", protect))
	}
	items = append(items, widget.NewFormItem("Senha", password))
	if !d.profile.Exists {
		items = append(items, widget.NewFormItem("Confirmar senha", confirm))
	}
	form := widget.NewForm(items...)
	description := caption("A chave principal gera uma identidade distinta para cada repositório.\n" + d.profile.Path)
	errorLabel := caption("")
	var popup *dialog.CustomDialog
	submit := widget.NewButton(action, nil)
	submit.OnTapped = func() {
		if d.busy {
			return
		}
		if (d.profile.Exists || encrypted) && password.Text == "" {
			errorLabel.SetText("Informe a senha.")
			return
		}
		if !d.profile.Exists && encrypted && password.Text != confirm.Text {
			errorLabel.SetText("As senhas precisam ser iguais.")
			return
		}
		secret := []byte(password.Text)
		if !d.profile.Exists && !encrypted {
			secret = nil
		}
		password.SetText("")
		confirm.SetText("")
		args := []string{"profile", "unlock"}
		if !d.profile.Exists {
			args = []string{"profile", "create"}
			if encrypted {
				args = append(args, "--encrypt")
			}
		}
		// Keep the form open after a bad password so the user can retry.
		d.run("Abrindo chave local…", func(ctx context.Context) (func(), error) {
			_, err := d.backend.run(ctx, "", secret, args...)
			if err != nil {
				for i := range secret {
					secret[i] = 0
				}
				return nil, err
			}
			status, err := d.backend.profile(ctx)
			if err != nil {
				for i := range secret {
					secret[i] = 0
				}
				return nil, err
			}
			return func() {
				d.clearSecret()
				d.secret = secret
				d.profile = status
				d.unlocked = true
				d.updateIdentity()
				popup.Hide()
			}, nil
		})
	}
	popup = dialog.NewCustom(heading, "Fechar", container.NewVBox(description, form, errorLabel, submit), d.window)
	popup.Resize(fyne.NewSize(640, 360))
	popup.Show()
}

func (d *desktop) repositoryDialog(fork bool) {
	if !d.requireIdentity() {
		return
	}
	name := widget.NewEntry()
	name.SetPlaceHolder("meu-projeto")
	name.Validator = func(value string) error {
		part := strings.TrimSpace(value)
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "/\\") {
			return fmt.Errorf("informe apenas o nome da nova pasta")
		}
		return nil
	}
	parent := widget.NewEntry()
	home, _ := filepath.Abs(".")
	if r, ok := d.current(); ok {
		home = filepath.Dir(r.Path)
	}
	parent.SetText(home)
	chooseParent := widget.NewButton("Escolher pasta…", func() {
		dialog.ShowFolderOpen(func(uri fyne.ListableURI, err error) {
			if err != nil {
				dialog.ShowError(err, d.window)
			} else if uri != nil {
				parent.SetText(uri.Path())
			}
		}, d.window)
	})
	source := widget.NewEntry()
	source.SetPlaceHolder("Pasta, commit JSON ou endereço .p2pgit")
	if r, ok := d.current(); ok {
		source.SetText(r.Path)
	}
	items := []*widget.FormItem{}
	if fork {
		browse := widget.NewButton("Pasta de origem…", func() {
			dialog.ShowFolderOpen(func(uri fyne.ListableURI, err error) {
				if err != nil {
					dialog.ShowError(err, d.window)
				} else if uri != nil {
					source.SetText(uri.Path())
				}
			}, d.window)
		})
		items = append(items, widget.NewFormItem("Origem", container.NewBorder(nil, nil, nil, browse, source)))
	}
	items = append(items, widget.NewFormItem("Nome da pasta", name), widget.NewFormItem("Criar dentro de", container.NewBorder(nil, nil, nil, chooseParent, parent)))
	heading := "Novo repositório"
	if fork {
		heading = "Criar fork"
	}
	var popup *dialog.FormDialog
	popup = dialog.NewForm(heading, "Criar", "Cancelar", items, func(accepted bool) {
		if !accepted {
			return
		}
		part := strings.TrimSpace(name.Text)
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "/\\") {
			dialog.ShowError(fmt.Errorf("informe apenas o nome da nova pasta"), d.window)
			return
		}
		out, err := filepath.Abs(filepath.Join(parent.Text, part))
		if err != nil {
			dialog.ShowError(err, d.window)
			return
		}
		args := []string{"new", "--", out}
		if fork {
			if strings.TrimSpace(source.Text) == "" {
				dialog.ShowError(fmt.Errorf("informe a origem do fork"), d.window)
				return
			}
			args = []string{"fork", "--out", out, "--", strings.TrimSpace(source.Text)}
		}
		d.run("Criando repositório…", func(ctx context.Context) (func(), error) {
			_, err := d.backend.run(ctx, "", d.secret, args...)
			if err != nil {
				return nil, err
			}
			r, err := d.backend.load(ctx, out)
			return func() { d.add(r) }, err
		})
	}, d.window)
	popup.Resize(fyne.NewSize(750, 270))
	popup.Show()
}

func (d *desktop) commitDialog() {
	r, ok := d.requireRepository()
	if !ok || !d.requireIdentity() {
		return
	}
	message := widget.NewEntry()
	message.SetPlaceHolder("Descreva as alterações deste snapshot")
	message.Validator = func(value string) error {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("informe uma mensagem")
		}
		return nil
	}
	dialog.ShowForm("Commit · "+filepath.Base(r.Path), "Assinar commit", "Cancelar", []*widget.FormItem{widget.NewFormItem("Mensagem", message)}, func(accepted bool) {
		if !accepted {
			return
		}
		msg := strings.TrimSpace(message.Text)
		if msg == "" {
			dialog.ShowError(fmt.Errorf("informe uma mensagem para o commit"), d.window)
			return
		}
		d.run("Assinando commit…", func(ctx context.Context) (func(), error) {
			text, err := d.backend.run(ctx, r.Path, d.secret, "commit", "--message="+msg)
			if err != nil {
				return nil, err
			}
			updated, err := d.backend.load(ctx, r.Path)
			return func() { d.appendLog(text); d.add(updated) }, err
		})
	}, d.window)
}
func (d *desktop) prDialog() {
	r, ok := d.requireRepository()
	if !ok || !d.requireIdentity() {
		return
	}
	if r.Status.Head == "" {
		dialog.ShowInformation("Pull request", "Faça um commit antes de criar o PR.", d.window)
		return
	}
	target := widget.NewEntry()
	target.SetText(r.Status.Upstream)
	target.SetPlaceHolder("Endereço .p2pgit do repositório original")
	out := widget.NewEntry()
	out.SetText(filepath.Join(filepath.Dir(r.Path), "pr_"+short(r.Status.Head)+".json"))
	browse := widget.NewButton("Pasta de saída…", func() {
		dialog.ShowFolderOpen(func(uri fyne.ListableURI, err error) {
			if err != nil {
				dialog.ShowError(err, d.window)
				return
			}
			if uri != nil {
				out.SetText(filepath.Join(uri.Path(), "pr_"+short(r.Status.Head)+".json"))
			}
		}, d.window)
	})
	dialog.ShowForm("Pull request assinado", "Criar PR", "Cancelar", []*widget.FormItem{widget.NewFormItem("Destino", target), widget.NewFormItem("Arquivo JSON", container.NewBorder(nil, nil, nil, browse, out))}, func(accepted bool) {
		if !accepted {
			return
		}
		path, err := filepath.Abs(out.Text)
		if err != nil {
			dialog.ShowError(err, d.window)
			return
		}
		if strings.TrimSpace(target.Text) == "" || strings.TrimSpace(out.Text) == "" {
			dialog.ShowError(fmt.Errorf("preencha o endereço de destino e o arquivo de saída"), d.window)
			return
		}
		for _, part := range strings.Split(filepath.ToSlash(path), "/") {
			if strings.EqualFold(part, ".p2pgit") {
				dialog.ShowError(fmt.Errorf("salve o PR fora da pasta de metadados .p2pgit"), d.window)
				return
			}
		}
		submit := func() {
			d.run("Criando e publicando PR…", func(ctx context.Context) (func(), error) {
				text, err := d.backend.run(ctx, r.Path, d.secret, "create-pr", "--out", path, "--", strings.TrimSpace(target.Text))
				return func() {
					d.appendLog(text)
					view := widget.NewMultiLineEntry()
					view.SetText(text)
					view.Disable()
					popup := dialog.NewCustom("Resultado do pull request", "Fechar", container.NewScroll(view), d.window)
					popup.Resize(fyne.NewSize(800, 480))
					popup.Show()
				}, err
			})
		}
		confirmOverwrite(path, d.window, submit)
	}, d.window)
}
func (d *desktop) historyDialog() {
	r, ok := d.requireRepository()
	if !ok {
		return
	}
	popup := dialog.NewCustom("Histórico · "+filepath.Base(r.Path), "Fechar", container.NewVScroll(d.commitGraph(r)), d.window)
	popup.Resize(fyne.NewSize(780, 520))
	popup.Show()
}
func (d *desktop) networkDialog() {
	text := caption("O nó Kademlia distribui os commits assinados e recebe PRs. Configure os peers bootstrap em ~/.p2pgit/bootstrap.txt, um multiaddr por linha.\n\nO backend atual não expõe contagem de peers, mapa geográfico nem taxas de transferência. Acompanhe o retorno do nó na aba Atividade.")
	popup := dialog.NewCustom("Rede DHT", "Fechar", container.NewVBox(d.nodeLabelCopy(), text, container.NewHBox(widget.NewButton("Iniciar nó / semear", d.startNode), widget.NewButton("Parar nó", d.stopNode))), d.window)
	popup.Resize(fyne.NewSize(670, 330))
	popup.Show()
}
func (d *desktop) nodeLabelCopy() *widget.Label { return widget.NewLabel(d.nodeLabel.Text) }
func (d *desktop) settingsDialog() {
	text := caption("Backend\n" + d.backend.binary + "\n\nPerfil local\n" + d.profile.Path + "\n\nOs caminhos dos repositórios são lembrados nesta máquina. Cada snapshot de código mantém o limite de 512 KB do GitTorrent.")
	popup := dialog.NewCustom("Configurações", "Fechar", text, d.window)
	popup.Resize(fyne.NewSize(700, 330))
	popup.Show()
}
