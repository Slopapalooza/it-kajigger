package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"kajigger/internal/release"
)

// releaseCommand is `kajigger release …`: the signing tools of the release pipeline (docs/self-update.md).
//
//	kajigger release keygen -out release-key.txt    new key pair; prints the public key, writes the private key
//	kajigger release pubkey                         public key of the private key in $KAJIGGER_RELEASE_KEY
//	kajigger release sign -in release.json          writes release.json.sig with the key in $KAJIGGER_RELEASE_KEY
//	kajigger release verify -in release.json -pub <key>
func releaseCommand(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: kajigger release keygen|pubkey|sign|verify [flags]")
		return 2
	}
	fs := flag.NewFlagSet("release "+args[0], flag.ContinueOnError)
	in := fs.String("in", "release.json", "manifest file")
	out := fs.String("out", "", "output file")
	pub := fs.String("pub", "", "base64 public key (verify)")
	keyEnv := fs.String("key-env", "KAJIGGER_RELEASE_KEY", "environment variable holding the base64 private key")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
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
		fmt.Println("private key written to", *out, "- store it as the GitHub Actions secret KAJIGGER_RELEASE_KEY, then delete the file")
	case "pubkey":
		p, err := release.PublicKeyOf(os.Getenv(*keyEnv))
		if err != nil {
			return fail(err)
		}
		fmt.Println(p)
	case "sign":
		raw, err := os.ReadFile(*in)
		if err != nil {
			return fail(err)
		}
		seed := os.Getenv(*keyEnv)
		if seed == "" {
			return fail(fmt.Errorf("set %s to the private key", *keyEnv))
		}
		p, err := release.PublicKeyOf(seed)
		if err != nil {
			return fail(err)
		}
		sig, err := release.Sign(raw, seed)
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
		fmt.Fprintln(os.Stderr, "usage: kajigger release keygen|pubkey|sign|verify [flags]")
		return 2
	}
	return 0
}
