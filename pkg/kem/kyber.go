package kem

import (
	circlkem "github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/kyber/kyber1024"

	crypto "github.com/jeremyhahn/go-libsignal/pkg/util/crypto"
)

var kyber1024Scheme = kyber1024.Scheme()

// kyber1024Generate returns a new serialized key pair. The caller owns sk and
// must move or wipe it.
func kyber1024Generate(scheme circlkem.Scheme) (pk, sk []byte, err error) {
	pub, priv, err := scheme.GenerateKeyPair()
	if err != nil {
		return nil, nil, &KeyGenError{Algorithm: "kyber1024", Err: err}
	}
	pk, err = pub.MarshalBinary()
	if err != nil {
		return nil, nil, &MarshalError{Algorithm: "kyber1024", KeyKind: "public", Err: err}
	}
	sk, err = priv.MarshalBinary()
	if err != nil {
		return nil, nil, &MarshalError{Algorithm: "kyber1024", KeyKind: "secret", Err: err}
	}
	return pk, sk, nil
}

// kyber1024Encapsulate returns a ciphertext and shared secret for publicKey.
// The caller owns ss and must move or wipe it.
func kyber1024Encapsulate(scheme circlkem.Scheme, publicKey *PublicKey) (ct, ss []byte, err error) {
	if publicKey.Type() != KeyTypeKyber1024 {
		return nil, nil, &KeyTypeMismatchError{Expected: KeyTypeKyber1024, Actual: publicKey.Type()}
	}
	pk, err := scheme.UnmarshalBinaryPublicKey(publicKey.Data())
	if err != nil {
		return nil, nil, &UnmarshalError{Algorithm: "kyber1024", KeyKind: "public", Err: err}
	}
	ct, ss, err = scheme.Encapsulate(pk)
	if err != nil {
		return nil, nil, &EncapsulationError{Algorithm: "kyber1024", Err: err}
	}
	return ct, ss, nil
}

// secretKeyData is the part of SecretKey and GuardedSecretKey that
// decapsulation needs. Data returns a copy owned by the caller.
type secretKeyData interface {
	Type() KeyType
	Data() []byte
}

// kyber1024Decapsulate recovers the shared secret from ciphertext. The caller
// owns the result and must move or wipe it.
func kyber1024Decapsulate(scheme circlkem.Scheme, secretKey secretKeyData, ciphertext *Ciphertext) ([]byte, error) {
	if secretKey.Type() != KeyTypeKyber1024 {
		return nil, &KeyTypeMismatchError{Expected: KeyTypeKyber1024, Actual: secretKey.Type(), KeyKind: "secret key"}
	}
	if ciphertext.Type() != KeyTypeKyber1024 {
		return nil, &KeyTypeMismatchError{Expected: KeyTypeKyber1024, Actual: ciphertext.Type(), KeyKind: "ciphertext"}
	}

	// The scheme copies the key bytes, so wipe ours as soon as they are parsed.
	skBytes := secretKey.Data()
	sk, err := scheme.UnmarshalBinaryPrivateKey(skBytes)
	crypto.Zeroize(skBytes)
	if err != nil {
		return nil, &UnmarshalError{Algorithm: "kyber1024", KeyKind: "secret", Err: err}
	}

	ss, err := scheme.Decapsulate(sk, ciphertext.Data())
	if err != nil {
		return nil, &DecapsulationError{Algorithm: "kyber1024", Err: err}
	}
	return ss, nil
}

// Kyber1024KEM implements the KEM interface using Kyber-1024.
type Kyber1024KEM struct{}

// NewKyber1024KEM returns a new Kyber1024KEM instance.
func NewKyber1024KEM() *Kyber1024KEM {
	return &Kyber1024KEM{}
}

// KeyType returns KeyTypeKyber1024.
func (k *Kyber1024KEM) KeyType() KeyType {
	return KeyTypeKyber1024
}

// Generate creates a new Kyber-1024 key pair.
func (k *Kyber1024KEM) Generate() (*KeyPair, error) {
	pkBytes, skBytes, err := kyber1024Generate(kyber1024Scheme)
	if err != nil {
		return nil, err
	}
	defer crypto.Zeroize(skBytes)

	secretKey, skErr := NewSecretKey(KeyTypeKyber1024, skBytes)
	if skErr != nil {
		return nil, skErr
	}

	return &KeyPair{
		Public: NewPublicKey(KeyTypeKyber1024, pkBytes),
		Secret: secretKey,
	}, nil
}

// Encapsulate generates a shared secret and ciphertext for the given public key.
func (k *Kyber1024KEM) Encapsulate(publicKey *PublicKey) (*SharedSecret, *Ciphertext, error) {
	ct, ssBytes, err := kyber1024Encapsulate(kyber1024Scheme, publicKey)
	if err != nil {
		return nil, nil, err
	}
	defer crypto.Zeroize(ssBytes)

	var ss SharedSecret
	copy(ss[:], ssBytes)

	return &ss, NewCiphertext(KeyTypeKyber1024, ct), nil
}

// Decapsulate recovers the shared secret from the given ciphertext using the secret key.
func (k *Kyber1024KEM) Decapsulate(secretKey *SecretKey, ciphertext *Ciphertext) (*SharedSecret, error) {
	ssBytes, err := kyber1024Decapsulate(kyber1024Scheme, secretKey, ciphertext)
	if err != nil {
		return nil, err
	}
	defer crypto.Zeroize(ssBytes)

	var ss SharedSecret
	copy(ss[:], ssBytes)

	return &ss, nil
}
