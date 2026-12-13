package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"image/color"
	"io"
	"mime"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"filippo.io/edwards25519"
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/awnumar/memguard"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	defaultPadding = 4096
	paddingChars   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	separator      = "\n=== PADDING SEPARATOR ===\n"
	sizePrefix     = "PADDING_SIZE:"
	uint64Bytes    = 8
)

type fixedWidthLayout struct {
	width float32
}

func (f *fixedWidthLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	if len(objects) > 0 {
		objects[0].Resize(fyne.NewSize(f.width, objects[0].MinSize().Height))
		objects[0].Move(fyne.NewPos(0, 0))
	}
}

func (f *fixedWidthLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	if len(objects) > 0 {
		return fyne.NewSize(f.width, objects[0].MinSize().Height)
	}
	return fyne.NewSize(f.width, 0)
}

func encodeMIMESubject(input string) string {
	if input == " " {
		return " "
	}
	encoded := mime.BEncoding.Encode("UTF-8", input)
	parts := strings.Split(encoded, "?=")
	if len(parts) <= 1 {
		return encoded
	}
	var result string
	for i, part := range parts[:len(parts)-1] {
		if i > 0 {
			result += " "
		}
		result += part + "?=\n"
	}
	result += parts[len(parts)-1]
	return strings.TrimSuffix(result, "\n")
}

func isValidEmail(email string) bool {
	pattern := `^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`
	matched, _ := regexp.MatchString(pattern, email)
	return matched
}

func validatePublicKey(content string) error {
	if strings.TrimSpace(content) == "" {
		return errors.New("key content is empty")
	}
	block, _ := pem.Decode([]byte(content))
	if block == nil {
		return errors.New("no PEM block found")
	}
	if block.Type != "PUBLIC KEY" {
		return fmt.Errorf("wrong PEM type %q (expected \"PUBLIC KEY\")", block.Type)
	}
	if len(block.Bytes) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid key size: %d bytes (expected %d)", len(block.Bytes), ed25519.PublicKeySize)
	}
	return nil
}

func ed25519PublicKeyToCurve25519(pk *memguard.LockedBuffer) (*memguard.LockedBuffer, error) {
	if pk == nil || pk.Size() != ed25519.PublicKeySize {
		return nil, errors.New("invalid public key size")
	}
	p, err := new(edwards25519.Point).SetBytes(pk.Bytes())
	if err != nil {
		return nil, fmt.Errorf("invalid public key")
	}
	return memguard.NewBufferFromBytes(p.BytesMontgomery()), nil
}

func ed25519PrivateKeyToCurve25519(pk *memguard.LockedBuffer) (*memguard.LockedBuffer, error) {
	if pk == nil || pk.Size() != ed25519.PrivateKeySize {
		return nil, errors.New("invalid private key size")
	}
	h := sha512.New()
	h.Write(pk.Bytes()[:ed25519.SeedSize])
	out := h.Sum(nil)
	return memguard.NewBufferFromBytes(out[:curve25519.ScalarSize]), nil
}

func encrypt(pubKey *memguard.LockedBuffer, r io.Reader, w io.Writer) error {
	if pubKey == nil || pubKey.Size() != ed25519.PublicKeySize {
		return errors.New("encryption requires a valid public key (32 bytes)")
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("data could not be read")
	}
	secureData := memguard.NewBufferFromBytes(data)
	defer secureData.Destroy()
	curvePub, err := ed25519PublicKeyToCurve25519(pubKey)
	if err != nil {
		return fmt.Errorf("key conversion failed")
	}
	defer curvePub.Destroy()
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("temporary key pair could not be generated")
	}
	ephPriv := memguard.NewBufferFromBytes(edPriv)
	ephPub := memguard.NewBufferFromBytes(edPub)
	defer ephPriv.Destroy()
	defer ephPub.Destroy()
	curveEphPriv, err := ed25519PrivateKeyToCurve25519(ephPriv)
	if err != nil {
		return fmt.Errorf("ephemeral private key conversion failed")
	}
	defer curveEphPriv.Destroy()
	curveEphPub, err := ed25519PublicKeyToCurve25519(ephPub)
	if err != nil {
		return fmt.Errorf("ephemeral public key conversion failed")
	}
	defer curveEphPub.Destroy()
	sharedSecret, err := curve25519.X25519(curveEphPriv.Bytes(), curvePub.Bytes())
	if err != nil {
		return fmt.Errorf("key exchange failed")
	}
	secureSecret := memguard.NewBufferFromBytes(sharedSecret)
	defer secureSecret.Destroy()
	aead, err := chacha20poly1305.NewX(secureSecret.Bytes())
	if err != nil {
		return fmt.Errorf("encryption algorithm could not be initialized")
	}
	nonce := memguard.NewBuffer(aead.NonceSize())
	defer nonce.Destroy()
	if _, err := rand.Read(nonce.Bytes()); err != nil {
		return fmt.Errorf("nonce could not be generated")
	}
	ciphertext := aead.Seal(nil, nonce.Bytes(), secureData.Bytes(), nil)
	output := bytes.Buffer{}
	output.Write(curveEphPub.Bytes())
	output.Write(nonce.Bytes())
	output.Write(ciphertext)
	encoded := base64.StdEncoding.EncodeToString(output.Bytes())
	_, err = fmt.Fprintln(w, chunk64(encoded))
	return err
}

func chunk64(s string) string {
	var buf strings.Builder
	const chunkSize = 64
	for len(s) > 0 {
		chunk := s
		if len(s) > chunkSize {
			chunk = s[:chunkSize]
		}
		buf.WriteString(chunk)
		buf.WriteString("\n")
		s = s[len(chunk):]
	}
	return strings.TrimSpace(buf.String())
}

func pad(r io.Reader, size int, w io.Writer) error {
	original, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("read error during padding")
	}
	estimatedMetadataSize := len(separator) + len(sizePrefix) + base64.StdEncoding.EncodedLen(uint64Bytes)
	if size < len(original)+estimatedMetadataSize {
		return fmt.Errorf("target size %d too small for content, minimum approx. %d bytes",
			size, len(original)+estimatedMetadataSize)
	}
	paddingNeeded := size - len(original) - estimatedMetadataSize
	padding := strings.Repeat(paddingChars, paddingNeeded/len(paddingChars)+1)[:paddingNeeded]
	var sizeBytesBuf bytes.Buffer
	sizeBytesBuf.Grow(uint64Bytes)
	if err := binary.Write(&sizeBytesBuf, binary.LittleEndian, uint64(paddingNeeded)); err != nil {
		return fmt.Errorf("padding size could not be encoded")
	}
	sizeBase64 := base64.StdEncoding.EncodeToString(sizeBytesBuf.Bytes())
	sizeMarker := sizePrefix + sizeBase64
	_, err = fmt.Fprintf(w, "%s%s%s%s", original, separator, padding, sizeMarker)
	return err
}

func isCanvasEmpty(text string) bool {
	return strings.TrimSpace(text) == ""
}

func secureClearEntry(entry *widget.Entry, w fyne.Window) {
	entry.SetText("")
	entry.Refresh()
	w.Clipboard().SetContent("")
}

type greenThemeWrapper struct {
	base fyne.Theme
}

func (g *greenThemeWrapper) Font(s fyne.TextStyle) fyne.Resource {
	return theme.DefaultTheme().Font(s)
}

func (g *greenThemeWrapper) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	switch name {
	case theme.ColorNamePrimary:
		return color.NRGBA{R: 34, G: 139, B: 34, A: 255}
	case theme.ColorNameForegroundOnPrimary:
		return color.NRGBA{R: 255, G: 255, B: 255, A: 255}
	case theme.ColorNameHyperlink:
		return color.NRGBA{R: 34, G: 139, B: 34, A: 255}
	default:
		return g.base.Color(name, variant)
	}
}

func (g *greenThemeWrapper) Icon(name fyne.ThemeIconName) fyne.Resource {
	return g.base.Icon(name)
}

func (g *greenThemeWrapper) Size(name fyne.ThemeSizeName) float32 {
	return g.base.Size(name)
}

type MPEApp struct {
	app          fyne.App
	window       fyne.Window
	textArea     *widget.Entry
	statusLabel  *widget.Label
	statusDetail *widget.Label
	themeSwitch  *widget.Button
	isDarkTheme  bool
	resetTimer   *time.Timer

	toEntry         *widget.Entry
	subjectEntry    *widget.Entry
	followupToEntry *widget.Entry
	referencesEntry *widget.Entry
	newsgroupsEntry *widget.Entry
}

func (m *MPEApp) updateStatus(status, detail string) {
	fyne.Do(func() {
		if m.resetTimer != nil {
			m.resetTimer.Stop()
			m.resetTimer = nil
		}
		m.statusLabel.SetText(status)
		m.statusDetail.SetText(detail)
		if status == "Complete" || status == "Error" {
			m.resetTimer = time.AfterFunc(5*time.Second, func() {
				fyne.Do(func() {
					if m.statusLabel.Text == status {
						m.statusLabel.SetText("Ready")
						m.statusDetail.SetText("MPE ready")
					}
					m.resetTimer = nil
				})
			})
		}
	})
}

func (m *MPEApp) getAdaptivePadding() float32 {
	scale := fyne.CurrentApp().Settings().Scale()
	padding := float32(8) * scale
	if padding < 6 {
		return 6
	}
	if padding > 16 {
		return 16
	}
	return padding
}

func (m *MPEApp) applygreenTheme() {
	m.app.Settings().SetTheme(&greenThemeWrapper{base: m.app.Settings().Theme()})
}

func (m *MPEApp) toggleTheme() {
	fyne.Do(func() {
		if m.isDarkTheme {
			m.app.Settings().SetTheme(theme.LightTheme())
			m.isDarkTheme = false
			m.themeSwitch.SetText("🌙")
		} else {
			m.app.Settings().SetTheme(theme.DarkTheme())
			m.isDarkTheme = true
			m.themeSwitch.SetText("☀️")
		}
		m.applygreenTheme()
		m.window.Content().Refresh()
	})
}

func (m *MPEApp) showInfoPopup() {
	linkURL, err := url.Parse("https://github.com/Ch1ffr3punk/Mailchuck-Proxy")
	if err != nil {
		fyne.LogError("Could not parse URL", err)
	}

	openSourceLink := widget.NewHyperlinkWithStyle("An Open Source project", linkURL, fyne.TextAlignCenter, fyne.TextStyle{})

	okButton := widget.NewButton("OK", func() {
		if overlays := m.window.Canvas().Overlays(); overlays.Top() != nil {
			overlays.Remove(overlays.Top())
		}
	})
	okButton.Importance = widget.HighImportance

	content := container.NewVBox(
		widget.NewLabelWithStyle("Mailchuck Proxy Encryptor v0.1.0",
			fyne.TextAlignCenter, fyne.TextStyle{Bold: true}),
		container.NewHBox(layout.NewSpacer(), openSourceLink, layout.NewSpacer()),
		widget.NewSeparator(),
		widget.NewLabelWithStyle("released under the Apache 2.0 license",
			fyne.TextAlignCenter, fyne.TextStyle{}),
		widget.NewLabelWithStyle("© 2026 Ch1ffr3punk",
			fyne.TextAlignCenter, fyne.TextStyle{}),
		container.NewHBox(layout.NewSpacer(), okButton, layout.NewSpacer()),
	)
	dialog.ShowCustomWithoutButtons("", content, m.window)
}

func (m *MPEApp) getMaxLabelWidth() float32 {
	labels := []string{"To:", "Subject:", "Followup-To:", "References:", "Newsgroups:"}
	var maxWidth float32 = 0
	for _, labelText := range labels {
		tmpLabel := widget.NewLabel(labelText)
		tmpLabel.TextStyle = fyne.TextStyle{Bold: true}
		if width := tmpLabel.MinSize().Width; width > maxWidth {
			maxWidth = width
		}
	}
	return maxWidth + 5
}

func (m *MPEApp) createCompactField(labelText string, entry fyne.CanvasObject) fyne.CanvasObject {
	labelWidget := widget.NewLabel(labelText + ":")
	labelWidget.TextStyle = fyne.TextStyle{Bold: true}
	labelWidget.Alignment = fyne.TextAlignTrailing
	maxLabelWidth := m.getMaxLabelWidth()
	return container.NewBorder(nil, nil, container.New(&fixedWidthLayout{width: maxLabelWidth}, labelWidget), nil, entry)
}

func (m *MPEApp) buildMessage(bodyText string) (string, error) {
	toText := strings.TrimSpace(m.toEntry.Text)
	if toText == "" {
		return "", errors.New("To: field cannot be empty")
	}
	if strings.Contains(toText, ",") {
		return "", errors.New("only one recipient allowed")
	}
	recipient := strings.TrimSpace(toText)
	if !isValidEmail(recipient) {
		return "", fmt.Errorf("invalid recipient email format: %s", recipient)
	}

	var message strings.Builder
	message.WriteString("To: " + recipient + "\n")
	if subject := strings.TrimSpace(m.subjectEntry.Text); subject != "" {
		encodedSubject := encodeMIMESubject(subject)
		message.WriteString("Subject: " + encodedSubject + "\n")
	}
	if followupTo := strings.TrimSpace(m.followupToEntry.Text); followupTo != "" {
		message.WriteString("Followup-To: " + followupTo + "\n")
	}
	if references := strings.TrimSpace(m.referencesEntry.Text); references != "" {
		message.WriteString("References: " + references + "\n")
	}
	if newsgroups := strings.TrimSpace(m.newsgroupsEntry.Text); newsgroups != "" {
		message.WriteString("Newsgroups: " + newsgroups + "\n")
	}
	message.WriteString("MIME-Version: 1.0\n")
	message.WriteString("Content-Type: text/plain; charset=UTF-8\n")
	message.WriteString("Content-Transfer-Encoding: 8bit\n")
	message.WriteString("\n")
	message.WriteString(bodyText)
	return message.String(), nil
}

func (m *MPEApp) clearAll() {
	for _, e := range []*widget.Entry{
		m.toEntry, m.subjectEntry, m.followupToEntry,
		m.referencesEntry, m.newsgroupsEntry, m.textArea,
	} {
		e.SetText("")
		e.Refresh()
	}
	m.window.Clipboard().SetContent("")
}

func (m *MPEApp) handleEncrypt() {
	if isCanvasEmpty(m.textArea.Text) {
		m.updateStatus("Error", "Input field is empty")
		return
	}

	bodyText := m.textArea.Text
	fullMessage, err := m.buildMessage(bodyText)
	if err != nil {
		m.updateStatus("Error", fmt.Sprintf("Header error: %v", err))
		return
	}

	m.updateStatus("Encrypt", "Select public key file...")
	dialog.ShowFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil {
			dialog.ShowError(err, m.window)
			m.updateStatus("Error", "Key selection failed")
			return
		}
		if reader == nil {
			m.updateStatus("Ready", "Encryption canceled")
			return
		}
		defer reader.Close()
		pemData, err := io.ReadAll(reader)
		if err != nil {
			dialog.ShowError(fmt.Errorf("file could not be read: %v", err), m.window)
			m.updateStatus("Error", "Key loading failed")
			return
		}
		block, rest := pem.Decode(pemData)
		if block == nil {
			dialog.ShowError(errors.New("no PEM block found in file"), m.window)
			m.updateStatus("Error", "Key validation failed")
			return
		}
		if len(bytes.TrimSpace(rest)) > 0 {
			fmt.Println("Warning: extra data after PEM block ignored")
		}
		if block.Type != "PUBLIC KEY" {
			dialog.ShowError(fmt.Errorf("wrong PEM type: got %q, expected \"PUBLIC KEY\"", block.Type), m.window)
			m.updateStatus("Error", "Key validation failed")
			return
		}
		if len(block.Bytes) != ed25519.PublicKeySize {
			dialog.ShowError(fmt.Errorf("invalid public key size: got %d bytes, expected %d",
				len(block.Bytes), ed25519.PublicKeySize), m.window)
			m.updateStatus("Error", "Key validation failed")
			return
		}
		rawKey := make([]byte, ed25519.PublicKeySize)
		copy(rawKey, block.Bytes)
		pubKey := memguard.NewBufferFromBytes(rawKey)
		m.updateStatus("Encrypt", "Encrypting...")
		go func(key *memguard.LockedBuffer) {
			defer key.Destroy()
			plain := []byte(fullMessage)
			var padBuffer bytes.Buffer
			if err := pad(bytes.NewReader(plain), defaultPadding, &padBuffer); err != nil {
				target := ((len(plain) / defaultPadding) + 1) * defaultPadding
				padBuffer.Reset()
				if err := pad(bytes.NewReader(plain), target, &padBuffer); err != nil {
					m.updateStatus("Error", fmt.Sprintf("Padding error: %v", err))
					return
				}
			}
			outputBuffer := &bytes.Buffer{}
			if err := encrypt(key, bytes.NewReader(padBuffer.Bytes()), outputBuffer); err != nil {
				m.updateStatus("Error", fmt.Sprintf("Encryption error: %v", err))
				return
			}
			fyne.Do(func() {
				m.textArea.SetText(outputBuffer.String())
				m.updateStatus("Complete", "Encryption successful")
			})
		}(pubKey)
	}, m.window)
}

func main() {
	os.Setenv("FYNE_DBUS_NO_NOTIFICATIONS", "1")
	memguard.CatchInterrupt()
	defer memguard.Purge()

	a := app.NewWithID("com.oc2mx.net.mailchuck.proxy.encryptor")
	w := a.NewWindow("Mailchuck Proxy Encryptor")
	w.Resize(fyne.NewSize(800, 760))
	w.CenterOnScreen()

	m := &MPEApp{
		app:         a,
		window:      w,
		isDarkTheme: true,
	}

	a.Settings().SetTheme(theme.DarkTheme())
	m.applygreenTheme()

	m.toEntry = widget.NewEntry()
	m.toEntry.SetPlaceHolder("Recipient")
	m.subjectEntry = widget.NewEntry()
	m.subjectEntry.SetPlaceHolder("Subject")
	m.followupToEntry = widget.NewEntry()
	m.followupToEntry.SetPlaceHolder("Followup-To (optional)")
	m.referencesEntry = widget.NewEntry()
	m.referencesEntry.SetPlaceHolder("Message-ID (optional)")
	m.newsgroupsEntry = widget.NewEntry()
	m.newsgroupsEntry.SetPlaceHolder("Newsgroups (optional)")

	textArea := widget.NewMultiLineEntry()
	textArea.SetPlaceHolder("Enter message...")
	textArea.TextStyle = fyne.TextStyle{Monospace: true}
	textScroll := container.NewScroll(textArea)
	textScroll.Direction = container.ScrollBoth
	textScroll.SetMinSize(fyne.NewSize(760, 320))
	m.textArea = textArea

	m.statusLabel = widget.NewLabel("Ready")
	m.statusLabel.TextStyle = fyne.TextStyle{Bold: true}
	m.statusDetail = widget.NewLabel("MPE ready")
	statusBar := container.NewVBox(
		widget.NewSeparator(),
		container.NewHBox(m.statusLabel, layout.NewSpacer()),
		m.statusDetail,
	)

	m.themeSwitch = widget.NewButton("☀️", m.toggleTheme)
	infoBtn := widget.NewButtonWithIcon("", theme.InfoIcon(), m.showInfoPopup)

	topBar := container.NewHBox(
		infoBtn, layout.NewSpacer(), m.themeSwitch,
	)

	headerSection := container.NewVBox(
		topBar,
		widget.NewSeparator(),
		m.createCompactField("To", m.toEntry),
		m.createCompactField("Subject", m.subjectEntry),
		m.createCompactField("Followup-To", m.followupToEntry),
		m.createCompactField("References", m.referencesEntry),
		m.createCompactField("Newsgroups", m.newsgroupsEntry),
		widget.NewSeparator(),
	)

	encryptBtn := widget.NewButtonWithIcon("Encrypt", theme.ConfirmIcon(), func() {
		m.handleEncrypt()
	})
	encryptBtn.Importance = widget.HighImportance

	clearBtn := widget.NewButtonWithIcon("Clear", theme.ContentClearIcon(), func() {
		m.clearAll()
		m.updateStatus("Ready", "Input and clipboard cleared")
	})
	clearBtn.Importance = widget.HighImportance

	buttonRow := container.New(
		layout.NewGridLayoutWithColumns(2),
		encryptBtn, clearBtn,
	)
	buttonBox := container.NewHBox(layout.NewSpacer(), buttonRow, layout.NewSpacer())

	mainContent := container.NewVBox(
		headerSection,
		textScroll,
		widget.NewSeparator(),
		buttonBox,
		widget.NewSeparator(),
		statusBar,
	)

	padded := container.New(
		layout.NewCustomPaddedLayout(
			m.getAdaptivePadding(), m.getAdaptivePadding(),
			m.getAdaptivePadding(), m.getAdaptivePadding(),
		),
		mainContent,
	)
	w.SetContent(padded)

	w.SetOnClosed(func() {
		m.clearAll()
	})

	w.ShowAndRun()
}
