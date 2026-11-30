package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
)

type nodeProcess struct {
	cancel context.CancelFunc
	path   string
}
type nodeLog struct {
	desktop *desktop
	mu      sync.Mutex
}

func (w *nodeLog) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	text := ansi.ReplaceAllString(string(data), "")
	fyne.Do(func() { w.desktop.appendLog(text) })
	return len(data), nil
}
func (d *desktop) startNode() {
	if d.busy {
		return
	}
	r, ok := d.requireRepository()
	if !ok || !d.requireIdentity() {
		return
	}
	if d.node != nil {
		dialog.ShowInformation("Nó DHT", "Já existe um nó em execução para "+d.node.path, d.window)
		return
	}
	secret := append([]byte(nil), d.secret...)
	d.run("Iniciando nó DHT…", func(ctx context.Context) (func(), error) {
		started := false
		defer func() {
			if !started {
				clear(secret)
			}
		}()
		if !backendHasNetwork(d.backend) {
			return nil, fmt.Errorf("compile o backend com 'cargo build --features network' para iniciar o nó DHT")
		}
		nodeCtx, cancel := context.WithCancel(d.ctx)
		cmd := exec.CommandContext(nodeCtx, d.backend.binary, "daemon")
		cmd.Dir = r.Path
		cmd.Stdin = bytes.NewReader(secret)
		writer := &nodeLog{desktop: d}
		cmd.Stdout = writer
		cmd.Stderr = writer
		if err := cmd.Start(); err != nil {
			cancel()
			return nil, err
		}
		started = true
		node := &nodeProcess{cancel: cancel, path: r.Path}
		return func() {
			d.node = node
			d.nodeLabel.SetText("Nó em execução · " + filepath.Base(r.Path))
			d.footer.SetText("Nó DHT em execução · consulte Atividade")
			go func() {
				defer clear(secret)
				err := cmd.Wait()
				cancel()
				fyne.Do(func() {
					if d.node != node {
						return
					}
					d.node = nil
					d.nodeLabel.SetText("Nó DHT parado")
					if err != nil {
						d.appendLog(err.Error())
					}
				})
			}()
		}, nil
	})
}
func (d *desktop) stopNode() {
	if d.node == nil {
		return
	}
	d.node.cancel()
	d.node = nil
	d.nodeLabel.SetText("Nó DHT parado")
	d.appendLog("Nó DHT encerrado")
}
func confirmOverwrite(path string, window fyne.Window, submit func()) {
	info, err := os.Stat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			dialog.ShowError(fmt.Errorf("destino precisa ser um arquivo regular"), window)
			return
		}
		dialog.ShowConfirm("Substituir arquivo?", path+" já existe. Confirma a substituição?", func(ok bool) {
			if ok {
				submit()
			}
		}, window)
		return
	}
	if !os.IsNotExist(err) {
		dialog.ShowError(err, window)
		return
	}
	submit()
}
