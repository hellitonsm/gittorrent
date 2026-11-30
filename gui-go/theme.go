package main

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

var (
	background = color.NRGBA{R: 15, G: 23, B: 35, A: 255}
	panel      = color.NRGBA{R: 29, G: 41, B: 54, A: 255}
	border     = color.NRGBA{R: 57, G: 74, B: 89, A: 255}
	ink        = color.NRGBA{R: 232, G: 239, B: 244, A: 255}
	muted      = color.NRGBA{R: 142, G: 163, B: 180, A: 255}
	green      = color.NRGBA{R: 48, G: 199, B: 135, A: 255}
	blue       = color.NRGBA{R: 54, G: 173, B: 224, A: 255}
)

type swarmTheme struct{}

func (swarmTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	switch name {
	case theme.ColorNameBackground:
		return background
	case theme.ColorNameForeground:
		return ink
	case theme.ColorNameButton, theme.ColorNameInputBackground:
		return panel
	case theme.ColorNamePrimary, theme.ColorNameFocus:
		return green
	case theme.ColorNameSelection:
		return color.NRGBA{R: 31, G: 70, B: 89, A: 255}
	case theme.ColorNameDisabled, theme.ColorNamePlaceHolder:
		return muted
	case theme.ColorNameSeparator, theme.ColorNameInputBorder:
		return border
	case theme.ColorNameHeaderBackground:
		return color.NRGBA{R: 38, G: 53, B: 69, A: 255}
	}
	return theme.DefaultTheme().Color(name, theme.VariantDark)
}
func (swarmTheme) Font(style fyne.TextStyle) fyne.Resource    { return theme.DefaultTheme().Font(style) }
func (swarmTheme) Icon(name fyne.ThemeIconName) fyne.Resource { return theme.DefaultTheme().Icon(name) }
func (swarmTheme) Size(name fyne.ThemeSizeName) float32 {
	switch name {
	case theme.SizeNamePadding:
		return 8
	case theme.SizeNameText:
		return 14
	case theme.SizeNameInputRadius:
		return 6
	}
	return theme.DefaultTheme().Size(name)
}

func title(text string, size float32, tint color.Color) *canvas.Text {
	t := canvas.NewText(text, tint)
	t.TextSize = size
	t.TextStyle.Bold = true
	return t
}
func caption(text string) *widget.Label {
	l := widget.NewLabel(text)
	l.Wrapping = fyne.TextWrapWord
	return l
}
func card(content fyne.CanvasObject) fyne.CanvasObject {
	bg := canvas.NewRectangle(panel)
	bg.CornerRadius = 9
	bg.StrokeColor = border
	bg.StrokeWidth = 1
	return container.NewStack(bg, container.NewPadded(content))
}
func fixed(width, height float32, content fyne.CanvasObject) fyne.CanvasObject {
	spacer := canvas.NewRectangle(color.Transparent)
	spacer.SetMinSize(fyne.NewSize(width, height))
	return container.NewStack(spacer, content)
}

// A repository icon drawn from the three connected commits of a Git graph.
func repoLogo() fyne.CanvasObject {
	line := canvas.NewLine(green)
	line.StrokeWidth = 3
	line.Position1 = fyne.NewPos(25, 19)
	line.Position2 = fyne.NewPos(25, 65)
	branch := canvas.NewLine(blue)
	branch.StrokeWidth = 3
	branch.Position1 = fyne.NewPos(25, 47)
	branch.Position2 = fyne.NewPos(57, 24)
	objects := []fyne.CanvasObject{line, branch}
	for _, p := range []fyne.Position{fyne.NewPos(17, 10), fyne.NewPos(17, 57), fyne.NewPos(49, 15)} {
		node := canvas.NewCircle(green)
		node.Resize(fyne.NewSize(16, 16))
		node.Move(p)
		objects = append(objects, node)
	}
	return fixed(80, 82, container.NewWithoutLayout(objects...))
}
