package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/dialog"
)

func main() {
	binary := flag.String("backend", "", "Caminho do backend git_torrent")
	flag.Parse()
	path, err := resolveBackend(*binary)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	a := app.NewWithID("io.gittorrent.desktop")
	a.Settings().SetTheme(swarmTheme{})
	window := a.NewWindow("GitTorrent · Rede P2P")
	window.Resize(fyne.NewSize(1440, 900))
	d := newDesktop(a, window, backend{path})
	window.SetContent(d.build())
	window.SetCloseIntercept(func() {
		if d.busy {
			dialog.ShowInformation("Operação em andamento", "Aguarde a operação terminar antes de fechar.", window)
			return
		}
		d.stopNode()
		d.clearSecret()
		d.cancel()
		window.SetCloseIntercept(nil)
		window.Close()
	})
	d.run("Verificando identidade local…", func(ctx context.Context) (func(), error) {
		profile, err := d.backend.profile(ctx)
		return func() {
			d.profile = profile
			d.unlocked = profile.Exists && !profile.Encrypted
			d.updateIdentity()
			if !d.unlocked {
				d.identityDialog()
			}
			d.restoreRepositories()
		}, err
	})
	window.ShowAndRun()
}

func backendHasNetwork(b backend) bool {
	output, err := b.run(context.Background(), "", nil, "--help")
	return err == nil && strings.Contains(output, "daemon")
}
