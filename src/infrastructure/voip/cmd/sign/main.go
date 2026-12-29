package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"strings"

	"github.com/aldinokemal/go-whatsapp-web-multidevice/infrastructure/voip/wire"
)

const (
	maxBinary   = 32 << 20
	maxManifest = 4096
)

var versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

type manifest struct {
	Version  string `json:"version"`
	Protocol int    `json:"protocol"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	SHA256   string `json:"sha256"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "voip-sign: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: voip-sign <keygen|sign> [flags]")
	}
	switch args[0] {
	case "keygen":
		return runKeygen(args[1:], out)
	case "sign":
		return runSign(args[1:], out)
	default:
		return fmt.Errorf("unknown subcommand %q (expected keygen or sign)", args[0])
	}
}

func runKeygen(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	outPath := fs.String("out", "", "path to write base64 Ed25519 private key (0600)")
	force := fs.Bool("force", false, "overwrite existing private key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *outPath == "" {
		return errors.New("keygen requires -out <path>")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if !*force {
		flags |= os.O_EXCL
	}
	f, err := os.OpenFile(*outPath, flags, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n")
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	_, err = fmt.Fprintf(out, "%s\n", base64.StdEncoding.EncodeToString(pub))
	return err
}

func runSign(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	keyPath := fs.String("key", "", "path to base64 Ed25519 seed file")
	binPath := fs.String("bin", "", "path to worker executable")
	version := fs.String("version", "", "semantic version X.Y.Z")
	goos := fs.String("os", runtime.GOOS, "target GOOS")
	goarch := fs.String("arch", runtime.GOARCH, "target GOARCH")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *binPath == "" || !versionRE.MatchString(*version) {
		return errors.New("sign requires -key <path> -bin <path> -version <X.Y.Z>")
	}
	priv, err := loadSeedKey(*keyPath)
	if err != nil {
		return err
	}
	bin, err := readBounded(*binPath, maxBinary)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(bin)
	data, err := json.Marshal(manifest{
		Version:  *version,
		Protocol: wire.Protocol,
		OS:       *goos,
		Arch:     *goarch,
		SHA256:   hex.EncodeToString(sum[:]),
	})
	if err != nil {
		return err
	}
	if len(data) > maxManifest {
		return errors.New("manifest exceeds 4096 bytes")
	}
	sig := ed25519.Sign(priv, data)
	if err := os.WriteFile(*binPath+".json", data, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(*binPath+".sig", sig, 0o644); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "signed %s (%s %s/%s sha256=%s)\n", *binPath, *version, *goos, *goarch, hex.EncodeToString(sum[:]))
	return err
}

func loadSeedKey(path string) (ed25519.PrivateKey, error) {
	raw, err := readBounded(path, 256)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode key: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid seed length %d (want %d)", len(seed), ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func readBounded(path string, max int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > max {
		return nil, fmt.Errorf("invalid file %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data := make([]byte, st.Size())
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, err
	}
	return data, nil
}
