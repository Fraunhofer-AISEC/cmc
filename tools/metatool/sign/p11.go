package sign

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/eclipse-keypont/crypto11"
)

func publicKeysEqual(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

func p11findSigner(ctx *crypto11.Context, cert *x509.Certificate, id, label []byte) (crypto11.Signer, error) {
	// user explicitly specified selection parameters
	if len(id) > 0 || len(label) > 0 {
		s, err := ctx.FindKeyPair(id, label)
		if err != nil {
			return nil, fmt.Errorf("failed to find key pair (id %x, label %q): %w", id, label, err)
		}
		if s == nil {
			return nil, fmt.Errorf("no key pair with id %x, label %q on token", id, label)
		}
		if !publicKeysEqual(cert.PublicKey, s.Public()) {
			return nil, errors.New("selected key does not match the certificate's public key")
		}
		return s, nil
	}

	// try SKI for fast lookup
	// hint only; never trusted without the public key check
	if len(cert.SubjectKeyId) > 0 {
		if s, err := ctx.FindKeyPair(cert.SubjectKeyId, nil); err == nil && s != nil &&
			publicKeysEqual(cert.PublicKey, s.Public()) {
			return s, nil
		}
	}

	// scan the token and search matching pubkey
	all, err := ctx.FindAllKeyPairs()
	if err != nil {
		return nil, fmt.Errorf("failed to enumerate key pairs: %w", err)
	}
	var match crypto11.Signer
	for _, s := range all {
		if !publicKeysEqual(cert.PublicKey, s.Public()) {
			continue
		}
		if match != nil {
			return nil, errors.New("several keys on the token match the certificate; select one with --key-id/--key-label")
		}
		match = s
	}
	if match == nil {
		return nil, errors.New("no key on the token matches the certificate's public key")
	}
	return match, nil
}
