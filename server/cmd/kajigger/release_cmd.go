package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"kajigger/internal/release"
)

// releaseCommand is `kajigger release …`: the signing tools of the release pipeline (docs/self-update.md). Releases
// are signed offline, on the maintainer's computer (deploy/sign-release.sh); the private key never goes to GitHub.
//
//	kajigger release keygen -out release-key.txt    new key pair; prints the public key, writes the private key
//	kajigger release pubkey -key-file <file>        public key of a private key
//	kajigger release check -in release.json -version 1.4.0 -image ghcr.io/owner/it-kajigger
//	                                                checks a draft's manifest against the registry before signing
//	kajigger release sign -in release.json -key-file <file> -pub <key>
//	                                                writes release.json.sig; refuses a key that is not -pub's
//	kajigger release verify -in release.json -pub <key>
//
// Without -key-file, pubkey and sign read the private key from $KAJIGGER_RELEASE_KEY (-key-env).
func releaseCommand(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: kajigger release keygen|pubkey|check|sign|verify [flags]")
		return 2
	}
	fs := flag.NewFlagSet("release "+args[0], flag.ContinueOnError)
	in := fs.String("in", "release.json", "manifest file")
	out := fs.String("out", "", "output file")
	pub := fs.String("pub", "", "base64 public key (verify)")
	keyEnv := fs.String("key-env", "KAJIGGER_RELEASE_KEY", "environment variable holding the base64 private key")
	keyFile := fs.String("key-file", "", "file holding the base64 private key (instead of -key-env)")
	wantVersion := fs.String("version", "", "version the manifest must name (check)")
	image := fs.String("image", "", "server image repository the manifest must name (check)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	// seed reads the private key: from -key-file, else from the environment. It is never printed.
	seed := func() (string, error) {
		if *keyFile != "" {
			b, err := os.ReadFile(*keyFile)
			if err != nil {
				return "", err
			}
			if k := strings.TrimSpace(string(b)); k != "" {
				return k, nil
			}
			return "", fmt.Errorf("%s is empty", *keyFile)
		}
		if k := os.Getenv(*keyEnv); k != "" {
			return k, nil
		}
		return "", fmt.Errorf("give -key-file, or set %s to the private key", *keyEnv)
	}
	switch args[0] {
	case "keygen":
		if *out == "" {
			return fail(fmt.Errorf("-out is required: the private key is written to that file, never printed"))
		}
		p, seed, err := release.GenerateKey()
		if err != nil {
			return fail(err)
		}
		// Never over an existing file: that could be the only copy of the current release key.
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fail(fmt.Errorf("%s: %w (choose a new file; an existing key is never overwritten)", *out, err))
		}
		if _, err := f.WriteString(seed + "\n"); err != nil {
			f.Close()
			return fail(err)
		}
		if err := f.Close(); err != nil {
			return fail(err)
		}
		fmt.Println("public key:", p)
		fmt.Println("private key written to", *out, "- keep it offline, with a backup copy; put the public key in deploy/release-public-key.txt")
	case "pubkey":
		k, err := seed()
		if err != nil {
			return fail(err)
		}
		p, err := release.PublicKeyOf(k)
		if err != nil {
			return fail(err)
		}
		fmt.Println(p)
	case "check":
		raw, err := os.ReadFile(*in)
		if err != nil {
			return fail(err)
		}
		m, err := checkManifest(raw, *wantVersion, *image, registryDigest)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("OK: version %s\n  %s\n  %s\nboth digests match the registry\n", m.Version, m.ImageRef(), m.UpdaterRef())
	case "sign":
		raw, err := os.ReadFile(*in)
		if err != nil {
			return fail(err)
		}
		k, err := seed()
		if err != nil {
			return fail(err)
		}
		p, err := release.PublicKeyOf(k)
		if err != nil {
			return fail(err)
		}
		// The public key the released builds carry (deploy/release-public-key.txt): a different private key would
		// sign a release that no server accepts.
		if want := strings.TrimSpace(*pub); want != "" && p != want {
			return fail(fmt.Errorf("this private key's public key is not %s", want))
		}
		sig, err := release.Sign(raw, k)
		if err != nil {
			return fail(err)
		}
		// Sign only what the servers will accept.
		if _, err := release.Verify(raw, sig, p); err != nil {
			return fail(err)
		}
		dst := *out
		if dst == "" {
			dst = *in + ".sig"
		}
		if err := os.WriteFile(dst, []byte(sig+"\n"), 0o644); err != nil {
			return fail(err)
		}
		fmt.Println("signed", *in, "->", dst)
	case "verify":
		raw, err := os.ReadFile(*in)
		if err != nil {
			return fail(err)
		}
		sig, err := os.ReadFile(*in + ".sig")
		if err != nil {
			return fail(err)
		}
		m, err := release.Verify(raw, strings.TrimSpace(string(sig)), *pub)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("OK: version %s, image %s\n", m.Version, m.ImageRef())
	default:
		fmt.Fprintln(os.Stderr, "usage: kajigger release keygen|pubkey|check|sign|verify [flags]")
		return 2
	}
	return 0
}
