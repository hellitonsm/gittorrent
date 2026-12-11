package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type desktop struct {
	setup                    *onboarding
	app                      fyne.App
	window                   fyne.Window
	backend                  backend
	ctx                      context.Context
	cancel                   context.CancelFunc
	profile                  profileStatus
	secret                   []byte
	unlocked, busy           bool
	repositories             []repository
	selected                 string
	filter                   string
	table                    *widget.Table
	details                  *fyne.Container
	footer, identity, counts *widget.Label
	nodeLabel                *widget.Label
	activity                 *widget.Entry
	logText                  string
	node                     *nodeProcess
}

func newDesktop(app fyne.App, window fyne.Window, b backend) *desktop {
	ctx, cancel := context.WithCancel(context.Background())
	return &desktop{app: app, window: window, backend: b, ctx: ctx, cancel: cancel, footer: widget.NewLabel("Backend local pronto"), identity: widget.NewLabel("Verificando identidade…"), counts: widget.NewLabel(""), nodeLabel: widget.NewLabel("Nó DHT parado"), details: container.NewStack()}
}
func (d *desktop) clearSecret() {
	clear(d.secret)
	d.secret = nil
}
func (d *desktop) replaceSecret(secret []byte) {
	d.clearSecret()
	d.secret = secret
}
func (d *desktop) appendLog(text string) {
	if text == "" {
		return
	}
	d.logText += time.Now().Format("15:04:05") + "  " + text + "\n"
	if len(d.logText) > 24000 {
		d.logText = d.logText[len(d.logText)-24000:]
	}
	if d.activity != nil {
		d.activity.SetText(d.logText)
	}
}
func (d *desktop) run(label string, work func(context.Context) (func(), error)) {
	if d.busy {
		dialog.ShowInformation("Aguarde", "Uma operação já está em andamento.", d.window)
		return
	}
	d.busy = true
	d.footer.SetText(label)
	d.appendLog(label)
	go func() {
		done, err := work(d.ctx)
		fyne.Do(func() {
			d.busy = false
			if err != nil {
				d.footer.SetText("Operação não concluída")
				d.appendLog(err.Error())
				dialog.ShowError(err, d.window)
				return
			}
			d.footer.SetText("Pronto · dados locais atualizados")
			if done != nil {
				done()
			}
		})
	}()
}
func (d *desktop) current() (repository, bool) {
	for _, r := range d.repositories {
		if r.Path == d.selected {
			return r, true
		}
	}
	return repository{}, false
}
func (d *desktop) requireRepository() (repository, bool) {
	r, ok := d.current()
	if !ok {
		dialog.ShowInformation("Selecione um repositório", "Abra ou crie uma pasta de repositório para continuar.", d.window)
	}
	return r, ok
}
func (d *desktop) requireIdentity() bool {
	if !d.unlocked {
		d.identityDialog()
		return false
	}
	return true
}
func (d *desktop) visible() []repository {
	rows := []repository{}
	for _, r := range d.repositories {
		if d.filter == "fork" && r.Status.Upstream == "" {
			continue
		}
		if d.filter == "local" && r.Status.Upstream != "" {
			continue
		}
		rows = append(rows, r)
	}
	return rows
}
func (d *desktop) setFilter(filter string) {
	d.filter = filter
	d.table.Refresh()
	rows := d.visible()
	if len(rows) == 0 {
		d.selected = ""
		d.table.UnselectAll()
		d.renderDetails()
		return
	}
	index := 0
	for i, row := range rows {
		if row.Path == d.selected {
			index = i
			break
		}
	}
	d.selected = rows[index].Path
	d.table.Select(widget.TableCellID{Row: index, Col: 0})
	d.renderDetails()
}

func (d *desktop) build() fyne.CanvasObject {
	d.identity.Truncation = fyne.TextTruncateEllipsis
	d.counts.Truncation = fyne.TextTruncateEllipsis
	d.nodeLabel.Truncation = fyne.TextTruncateEllipsis
	d.activity = widget.NewMultiLineEntry()
	d.activity.Disable()
	d.activity.SetPlaceHolder("As operações e os retornos do backend aparecem aqui.")
	header := container.NewVBox(title("GitTorrent", 30, ink), canvas.NewText("Rede descentralizada de código", muted))
	navigation := container.NewVBox(
		widget.NewButtonWithIcon("Todos os repositórios", theme.ListIcon(), func() { d.setFilter("") }),
		widget.NewButtonWithIcon("Meus repositórios", theme.StorageIcon(), func() { d.setFilter("local") }),
		widget.NewButtonWithIcon("Meus forks", theme.FolderOpenIcon(), func() { d.setFilter("fork") }),
		widget.NewSeparator(),
		widget.NewButtonWithIcon("Identidade e chave", theme.AccountIcon(), d.identityDialog),
		widget.NewButtonWithIcon("Rede DHT", theme.ComputerIcon(), d.networkDialog),
		widget.NewButtonWithIcon("Configurações", theme.SettingsIcon(), d.settingsDialog),
	)
	for _, object := range navigation.Objects {
		if button, ok := object.(*widget.Button); ok {
			button.Alignment = widget.ButtonAlignLeading
		}
	}
	side := container.NewBorder(container.NewVBox(repoLogo(), header, widget.NewSeparator(), navigation),
		card(container.NewVBox(d.identity, d.counts, d.nodeLabel)), nil, nil, layout.NewSpacer())
	sidebar := container.NewStack(canvas.NewRectangle(panel), container.NewPadded(fixed(235, 0, side)))
	actions := container.NewHBox(
		widget.NewButtonWithIcon("Novo", theme.ContentAddIcon(), func() { d.repositoryDialog(false) }),
		widget.NewButtonWithIcon("Abrir", theme.FolderOpenIcon(), d.openFolder),
		widget.NewButtonWithIcon("Fork / Clonar", theme.DownloadIcon(), func() { d.repositoryDialog(true) }),
		widget.NewSeparator(),
		widget.NewButtonWithIcon("Commit", theme.DocumentCreateIcon(), d.commitDialog),
		widget.NewButtonWithIcon("Criar PR", theme.MailSendIcon(), d.prDialog),
		widget.NewButtonWithIcon("Semear", theme.UploadIcon(), d.startNode),
		widget.NewButtonWithIcon("Parar nó", theme.MediaStopIcon(), d.stopNode),
		widget.NewButtonWithIcon("Atualizar", theme.ViewRefreshIcon(), d.refreshAll),
	)
	heading := container.NewBorder(nil, nil, title("Repositórios", 22, ink), widget.NewButtonWithIcon("Histórico", theme.HistoryIcon(), d.historyDialog), nil)
	d.table = widget.NewTable(func() (int, int) { return len(d.visible()), 6 }, func() fyne.CanvasObject {
		l := widget.NewLabel("Repositório")
		l.Truncation = fyne.TextTruncateEllipsis
		return l
	}, func(id widget.TableCellID, obj fyne.CanvasObject) {
		rows := d.visible()
		if id.Row >= len(rows) {
			return
		}
		r := rows[id.Row]
		values := []string{filepath.Base(r.Path), r.state(), fmt.Sprint(len(r.Commit.Files)), short(r.Status.Head), r.Commit.Message, r.Path}
		l := obj.(*widget.Label)
		l.TextStyle.Bold = id.Col == 0
		l.SetText(values[id.Col])
	})
	d.table.ShowHeaderRow = true
	headers := []string{"Repositório", "Estado", "Arquivos", "HEAD", "Último commit", "Pasta local"}
	d.table.CreateHeader = func() fyne.CanvasObject {
		return widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	}
	d.table.UpdateHeader = func(id widget.TableCellID, obj fyne.CanvasObject) {
		if id.Col >= 0 {
			obj.(*widget.Label).SetText(headers[id.Col])
		}
	}
	for col, width := range []float32{190, 125, 75, 125, 260, 300} {
		d.table.SetColumnWidth(col, width)
	}
	d.table.OnSelected = func(id widget.TableCellID) {
		rows := d.visible()
		if id.Row < len(rows) {
			d.selected = rows[id.Row].Path
			d.renderDetails()
		}
	}
	tableArea := container.NewBorder(container.NewVBox(heading, caption("Snapshots assinados · selecione um projeto para ver seus detalhes")), nil, nil, nil, card(d.table))
	split := container.NewVSplit(tableArea, d.details)
	split.SetOffset(0.46)
	d.renderDetails()
	body := container.NewBorder(container.NewPadded(actions), nil, nil, nil, container.NewPadded(split))
	footer := container.NewBorder(nil, nil, d.footer, widget.NewLabel("Ed25519 · SHA-256"), nil)
	content := container.NewBorder(nil, container.NewVBox(widget.NewSeparator(), footer), sidebar, nil, body)
	d.updateCounts()
	return content
}
func (d *desktop) updateCounts() {
	d.counts.SetText(fmt.Sprintf("%d repositório(s) nesta máquina", len(d.repositories)))
}
func (d *desktop) updateIdentity() {
	label := "Chave ainda não configurada"
	if d.profile.Exists {
		label = "Identidade desbloqueada"
		if !d.unlocked {
			label = "Identidade bloqueada"
		}
	}
	d.identity.SetText(label)
}
func (d *desktop) add(r repository) {
	found := false
	for i, old := range d.repositories {
		if old.Path == r.Path {
			d.repositories[i] = r
			found = true
			break
		}
	}
	if !found {
		d.repositories = append(d.repositories, r)
	}
	d.selected = r.Path
	d.persistRepositories()
	d.updateCounts()
	d.setFilter("")
}
func (d *desktop) persistRepositories() {
	paths := []string{}
	for _, r := range d.repositories {
		paths = append(paths, r.Path)
	}
	raw, _ := json.Marshal(paths)
	d.app.Preferences().SetString("repositories", string(raw))
}
func (d *desktop) restoreRepositories() {
	var paths []string
	_ = json.Unmarshal([]byte(d.app.Preferences().String("repositories")), &paths)
	if len(paths) == 0 {
		return
	}
	d.run("Abrindo repositórios recentes…", func(ctx context.Context) (func(), error) {
		rows := []repository{}
		for _, path := range paths {
			r, err := d.backend.load(ctx, path)
			if err != nil {
				r = repository{Path: path, Error: err.Error()}
			}
			rows = append(rows, r)
		}
		return func() {
			d.repositories = rows
			d.updateCounts()
			d.table.Refresh()
			if len(rows) > 0 {
				d.selected = rows[0].Path
			}
			d.setFilter(d.filter)
		}, nil
	})
}
func (d *desktop) refreshAll() {
	if d.busy {
		return
	}
	d.persistRepositories()
	d.restoreRepositories()
}
func (d *desktop) openPath(path string) {
	d.run("Abrindo repositório…", func(ctx context.Context) (func(), error) {
		r, err := d.backend.load(ctx, path)
		return func() { d.add(r) }, err
	})
}
func (d *desktop) openFolder() {
	dialog.ShowFolderOpen(func(uri fyne.ListableURI, err error) {
		if err != nil {
			dialog.ShowError(err, d.window)
			return
		}
		if uri != nil {
			d.openPath(uri.Path())
		}
	}, d.window)
}
func (d *desktop) renderDetails() {
	r, ok := d.current()
	if !ok {
		d.details.Objects = []fyne.CanvasObject{card(container.NewCenter(container.NewVBox(title("Seu código, sua identidade", 24, ink), caption("Crie um repositório ou abra uma pasta para começar."), container.NewHBox(widget.NewButton("Novo repositório", func() { d.repositoryDialog(false) }), widget.NewButton("Abrir pasta", d.openFolder)))))}
		d.details.Refresh()
		return
	}
	if r.Error != "" {
		d.details.Objects = []fyne.CanvasObject{card(caption(r.Error))}
		d.details.Refresh()
		return
	}
	address := widget.NewEntry()
	address.SetText(r.Status.Address)
	address.Disable()
	info := container.NewVBox(title(filepath.Base(r.Path), 21, ink), caption(r.Path), widget.NewSeparator(), widget.NewLabel("Endereço do repositório"), container.NewBorder(nil, nil, nil,
		widget.NewButtonWithIcon("Copiar", theme.ContentCopyIcon(), func() { d.window.Clipboard().SetContent(r.Status.Address) }), address))
	if r.Status.Upstream != "" {
		info.Add(caption("Origem do fork · " + r.Status.Upstream))
	}
	summary := container.NewGridWithColumns(3, card(container.NewVBox(title(fmt.Sprint(len(r.Commit.Files)), 24, green), caption("Arquivos no último snapshot"))), card(container.NewVBox(title(short(r.Status.Head), 20, blue), caption("HEAD assinado"))), card(container.NewVBox(title(r.state(), 20, ink), caption("Estado local"))))
	overview := container.NewVBox(info, summary)
	if r.Status.Head != "" {
		overview.Add(caption("Último commit · " + r.Commit.Message + "\n" + time.Unix(r.Commit.Timestamp, 0).Format("02/01/2006 15:04")))
	}
	overview.Add(caption("O nó DHT semeia os commits assinados. As operações de rede são registradas na aba Atividade."))
	files := make([]string, 0, len(r.Commit.Files))
	for name := range r.Commit.Files {
		files = append(files, name)
	}
	sort.Strings(files)
	fileList := widget.NewList(func() int { return len(files) }, func() fyne.CanvasObject { return widget.NewLabel("arquivo") }, func(id widget.ListItemID, obj fyne.CanvasObject) { obj.(*widget.Label).SetText(files[id]) })
	fileList.OnSelected = func(id widget.ListItemID) {
		view := widget.NewMultiLineEntry()
		view.SetText(r.Commit.Files[files[id]])
		view.Disable()
		popup := dialog.NewCustom(files[id], "Fechar", container.NewScroll(view), d.window)
		popup.Resize(fyne.NewSize(800, 550))
		popup.Show()
	}
	graph := d.commitGraph(r)
	tabs := container.NewAppTabs(container.NewTabItem("Visão geral", container.NewVScroll(overview)), container.NewTabItem("Commits", container.NewVScroll(graph)), container.NewTabItem("Arquivos", fileList), container.NewTabItem("Atividade", d.activity))
	d.details.Objects = []fyne.CanvasObject{card(tabs)}
	d.details.Refresh()
}
func (d *desktop) commitGraph(r repository) fyne.CanvasObject {
	rows := container.NewVBox()
	ctx := context.Background()
	// Re-verify immediately before rendering; no trust in earlier file reads.
	if _, err := d.backend.run(ctx, r.Path, nil, "verify", r.Path, "--chain"); err != nil {
		rows.Add(caption("Histórico não pôde ser verificado: " + err.Error()))
		return rows
	}
	if _, err := d.backend.run(ctx, r.Path, nil, "log"); err != nil {
		rows.Add(caption("Histórico não pôde ser lido: " + err.Error()))
		return rows
	}
	seen := map[string]bool{}
	pending := []string{r.Status.Head}
	for len(pending) > 0 && len(seen) < 50 {
		hash := pending[0]
		pending = pending[1:]
		if hash == "" || seen[hash] || len(hash) != 64 || strings.Trim(hash, "0123456789abcdef") != "" {
			continue
		}
		seen[hash] = true
		commitPath := filepath.Join(r.Path, ".p2pgit", "commit_"+hash+".json")
		if info, err := os.Lstat(commitPath); err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			rows.Add(caption("Histórico anterior indisponível nesta máquina."))
			continue
		}
		data, err := readCommitFile(commitPath)
		if err != nil {
			rows.Add(caption("Histórico anterior indisponível nesta máquina."))
			continue
		}
		var c commitRecord
		if json.Unmarshal(data, &c) != nil {
			rows.Add(caption("Objeto de commit corrompido ou não verificado."))
			continue
		}
		dot := canvas.NewCircle(green)
		kind := ""
		if len(c.MergeParents) > 0 {
			kind = " · merge"
		}
		rows.Add(container.NewBorder(nil, nil, container.NewCenter(fixed(12, 12, dot)), nil, container.NewVBox(title(short(hash)+"  "+c.Message+kind, 15, ink), canvas.NewText(time.Unix(c.Timestamp, 0).Format("02 jan 2006 · 15:04")+" · "+short(c.Author), muted))))
		if c.Parent != "" {
			pending = append(pending, c.Parent)
		}
		pending = append(pending, c.MergeParents...)
	}
	if len(seen) == 0 {
		rows.Add(caption("Este repositório ainda não tem commits."))
	}
	return rows
}
