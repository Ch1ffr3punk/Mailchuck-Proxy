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
	"flag"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"regexp"
	"strings"

	"github.com/awnumar/memguard"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	allowedFromDomain = "mailchuck.com"
	separator         = "\n=== PADDING SEPARATOR ===\n"
	sizePrefix        = "PADDING_SIZE:"
	uint64Bytes       = 8
)

var (
	fromDomainRe = regexp.MustCompile(`@([A-Za-z0-9.-]+)`)
	b64LineRe    = regexp.MustCompile(`^[A-Za-z0-9+/=]+$`)
)

func loadPrivateKey() (*memguard.LockedBuffer, error) {
	pemData, err := os.ReadFile("private.pem")
	if err != nil {
		return nil, errors.New("private key could not be read")
	}
	block, _ := pem.Decode(pemData)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("invalid private key format")
	}
	return memguard.NewBufferFromBytes(block.Bytes), nil
}

func generateKeypair() error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return errors.New("key pair generation failed")
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})
	if err := os.WriteFile("private.pem", privPEM, 0600); err != nil {
		return errors.New("private key could not be saved")
	}
	if err := os.WriteFile("public.pem", pubPEM, 0600); err != nil {
		return errors.New("public key could not be saved")
	}
	cwd, _ := os.Getwd()
	fmt.Printf("Keypair generated and saved in %s\n", cwd)
	fmt.Println("Public key:")
	fmt.Println(string(pubPEM))
	return nil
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

func decryptBytes(privKey *memguard.LockedBuffer, b64Input []byte) ([]byte, error) {
	if privKey == nil {
		return nil, errors.New("decryption requires a valid private key")
	}
	secureData := memguard.NewBufferFromBytes(b64Input)
	defer secureData.Destroy()

	cleaned := bytes.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, secureData.Bytes())

	decoded, err := base64.StdEncoding.DecodeString(string(cleaned))
	if err != nil {
		return nil, errors.New("base64 decoding failed")
	}
	const headerSize = curve25519.PointSize + chacha20poly1305.NonceSizeX
	if len(decoded) < headerSize {
		return nil, errors.New("message too short")
	}

	curvePriv, err := ed25519PrivateKeyToCurve25519(privKey)
	if err != nil {
		return nil, errors.New("private key conversion failed")
	}
	defer curvePriv.Destroy()

	ephPub := decoded[:curve25519.PointSize]
	nonce := decoded[curve25519.PointSize:headerSize]
	ciphertext := decoded[headerSize:]

	sharedSecret, err := curve25519.X25519(curvePriv.Bytes(), ephPub)
	if err != nil {
		return nil, errors.New("key exchange failed")
	}
	secureSecret := memguard.NewBufferFromBytes(sharedSecret)
	defer secureSecret.Destroy()

	aead, err := chacha20poly1305.NewX(secureSecret.Bytes())
	if err != nil {
		return nil, errors.New("decryption initialization failed")
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.New("decryption failed")
	}
	securePlaintext := memguard.NewBufferFromBytes(plaintext)
	defer securePlaintext.Destroy()

	out := make([]byte, securePlaintext.Size())
	copy(out, securePlaintext.Bytes())
	return out, nil
}

func unpadBytes(data []byte) ([]byte, error) {
	sepIndex := bytes.Index(data, []byte(separator))
	if sepIndex == -1 {
		return nil, errors.New("invalid format: separator not found")
	}
	remaining := data[sepIndex+len(separator):]
	sizeMarkerIndex := bytes.Index(remaining, []byte(sizePrefix))
	if sizeMarkerIndex == -1 {
		return nil, errors.New("invalid format: size marker missing")
	}
	sizeDataBase64 := remaining[sizeMarkerIndex+len(sizePrefix):]
	if len(sizeDataBase64) < base64.StdEncoding.EncodedLen(uint64Bytes) {
		return nil, errors.New("invalid size marker: base64 data too short")
	}
	sizeBytes, err := base64.StdEncoding.DecodeString(string(sizeDataBase64))
	if err != nil {
		return nil, errors.New("invalid base64 decoding of size marker")
	}
	if len(sizeBytes) != uint64Bytes {
		return nil, errors.New("invalid size marker format")
	}
	paddingSize := binary.LittleEndian.Uint64(sizeBytes)
	paddingContent := remaining[:sizeMarkerIndex]
	if len(paddingContent) != int(paddingSize) {
		return nil, errors.New("corrupted data (padding length mismatch)")
	}
	expectedTotalLength := sepIndex + len(separator) + int(paddingSize) + len(sizePrefix) + len(sizeDataBase64)
	if len(data) != expectedTotalLength {
		return nil, errors.New("corrupted data (total length mismatch)")
	}
	return data[:sepIndex], nil
}

func fromDomainMatches(msg *mail.Message) bool {
	fromHeader := msg.Header.Get("From")
	if fromHeader == "" {
		return false
	}
	m := fromDomainRe.FindStringSubmatch(fromHeader)
	if m == nil {
		return false
	}
	return strings.EqualFold(m[1], allowedFromDomain)
}

func decodeTransferEncoding(cte string, data []byte) []byte {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		cleaned := bytes.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\n':
				return -1
			}
			return r
		}, data)
		dec, err := base64.StdEncoding.DecodeString(string(cleaned))
		if err != nil {
			return data
		}
		return dec
	case "quoted-printable":
		dec, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(data)))
		if err != nil {
			return data
		}
		return dec
	default:
		return data
	}
}

func getPlainTextPart(header mail.Header, body io.Reader) (string, error) {
	mediaType, params, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil {
		mediaType = "text/plain"
	}

	if strings.HasPrefix(mediaType, "multipart/") {
		mr := multipart.NewReader(body, params["boundary"])
		var htmlFallback string
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", errors.New("multipart parsing failed")
			}
			ct := part.Header.Get("Content-Type")
			pt, _, _ := mime.ParseMediaType(ct)
			data, err := io.ReadAll(part)
			if err != nil {
				continue
			}
			decoded := decodeTransferEncoding(part.Header.Get("Content-Transfer-Encoding"), data)
			text := string(decoded)
			if pt == "text/plain" {
				return text, nil
			}
			if pt == "text/html" && htmlFallback == "" {
				htmlFallback = text
			}
		}
		return htmlFallback, nil
	}

	pt, _, _ := mime.ParseMediaType(header.Get("Content-Type"))
	if pt == "" {
		pt = mediaType
	}
	data, err := io.ReadAll(body)
	if err != nil {
		return "", errors.New("body could not be read")
	}
	decoded := decodeTransferEncoding(header.Get("Content-Transfer-Encoding"), data)
	if pt == "text/plain" || pt == "text/html" || pt == "" {
		return string(decoded), nil
	}
	return "", nil
}

func isBase64Text(text string) bool {
	lines := strings.Split(text, "\n")
	var nonEmpty []string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l != "" {
			nonEmpty = append(nonEmpty, l)
		}
	}
	if len(nonEmpty) == 0 {
		return false
	}
	for _, l := range nonEmpty {
		if !b64LineRe.MatchString(l) {
			return false
		}
	}
	joined := strings.Join(nonEmpty, "")
	return len(joined) >= 40 && len(joined)%4 == 0
}

func stripSignature(text string) string {
	lines := strings.Split(text, "\n")
	sigIndex := -1
	for i, line := range lines {
		if strings.TrimRight(line, " \t\r") == "--" {
			sigIndex = i
			break
		}
	}
	if sigIndex == -1 {
		return text
	}
	return strings.Join(lines[:sigIndex], "\n")
}

func headerName(line string) (string, bool) {
	colon := strings.Index(line, ":")
	if colon == -1 {
		return "", false
	}
	name := strings.TrimSpace(line[:colon])
	if name == "" {
		return "", false
	}
	return strings.ToLower(name), true
}

func isContinuation(line string) bool {
	return len(line) > 0 && (line[0] == ' ' || line[0] == '\t')
}

func sanitizeFirstLine(line string) bool {
	return !strings.ContainsRune(line, '\r')
}

func sanitizeContinuation(line string) bool {
	return isContinuation(line) && !strings.ContainsRune(line, '\r')
}

func processEmail(privKey *memguard.LockedBuffer, raw []byte) (string, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", errors.New("could not parse email")
	}

	if !fromDomainMatches(msg) {
		return "", errors.New("Rejected: From-Domain ist nicht mailchuck.com")
	}

	body, err := getPlainTextPart(msg.Header, msg.Body)
	if err != nil {
		return "", errors.New("could not extract body")
	}

	body = stripSignature(body)

	if !isBase64Text(body) {
		return "", errors.New("body is not a base64 ciphertext")
	}

	plaintext, err := decryptBytes(privKey, []byte(body))
	if err != nil {
		return "", errors.New("decryption failed")
	}
	unpadded, err := unpadBytes(plaintext)
	if err != nil {
		return "", errors.New("unpadding failed")
	}
	innerText := string(unpadded)

	headerEnd := strings.Index(innerText, "\n\n")
	if headerEnd == -1 {
		return "", errors.New("inner message has no header/body separator")
	}
	headerPart := innerText[:headerEnd]
	innerBody := innerText[headerEnd+2:]

	rawLines := strings.Split(headerPart, "\n")

	type headerEntry struct {
		name  string
		lines []string
	}

	var entries []headerEntry
	for i := 0; i < len(rawLines); i++ {
		line := strings.TrimSuffix(rawLines[i], "\r")
		if line == "" {
			continue
		}
		if isContinuation(line) {
			continue
		}
		name, ok := headerName(line)
		if !ok {
			continue
		}
		if !sanitizeFirstLine(line) {
			continue
		}
		group := []string{line}
		for j := i + 1; j < len(rawLines); j++ {
			next := strings.TrimSuffix(rawLines[j], "\r")
			if isContinuation(next) {
				if sanitizeContinuation(next) {
					group = append(group, next)
				}
				i = j
				continue
			}
			break
		}
		entries = append(entries, headerEntry{name: name, lines: group})
	}

	blocked := map[string]bool{
		"from":                        true,
		"return-path":                 true,
		"received":                    true,
		"dkim-signature":              true,
		"authentication-results":      true,
		"arc-seal":                    true,
		"arc-message-signature":       true,
		"arc-authentication-results":  true,
		"x-original-to":               true,
		"delivered-to":                true,
		"cc":                          true,
		"bcc":                         true,
	}

	var filtered []headerEntry
	for _, e := range entries {
		if blocked[e.name] {
			continue
		}
		filtered = append(filtered, e)
	}

	preferredOrder := []string{
		"to", "subject", "reply-to", "date",
		"message-id", "in-reply-to", "references", "newsgroups",
		"content-type", "content-transfer-encoding", "mime-version",
	}

	var ordered []headerEntry
	used := make(map[int]bool)
	for _, key := range preferredOrder {
		for idx, e := range filtered {
			if used[idx] {
				continue
			}
			if e.name == key {
				ordered = append(ordered, e)
				used[idx] = true
				break
			}
		}
	}
	for idx, e := range filtered {
		if !used[idx] {
			ordered = append(ordered, e)
		}
	}

	var out []string
	out = append(out, "From: Anonymous <anonymous@domain.tld>")
	for _, e := range ordered {
		out = append(out, e.lines...)
	}
	out = append(out, "")
	out = append(out, innerBody)

	result := strings.TrimRight(strings.Join(out, "\n"), " \t\r\n") + "\n"
	return result, nil
}

func main() {
	memguard.CatchInterrupt()
	defer memguard.Purge()

	genFlag := flag.Bool("g", false, "Generate a new Ed25519 keypair")
	flag.Parse()

	if *genFlag {
		if err := generateKeypair(); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	privKey, err := loadPrivateKey()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer privKey.Destroy()

	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error reading stdin")
		os.Exit(1)
	}
	if len(bytes.TrimSpace(input)) == 0 {
		fmt.Fprintln(os.Stderr, "Error: no input provided (pipe email via stdin)")
		os.Exit(1)
	}

	result, err := processEmail(privKey, input)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	if _, err := os.Stdout.WriteString(result); err != nil {
		fmt.Fprintln(os.Stderr, "Error writing output")
		os.Exit(1)
	}
}
