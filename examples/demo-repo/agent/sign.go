// Package agent signs update manifests (example).
package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

func NewSigner() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}
