package zkgroup

import (
	"github.com/gtank/ristretto255"
	"github.com/jeremyhahn/go-libsignal/pkg/zkcredential"
)

// CallLinkSecretParams contains the secret parameters for a call link.
type CallLinkSecretParams struct {
	UIDEncKeyPair *zkcredential.KeyPair
}

// CallLinkRootKeyMaxBytesForSHO is the maximum number of root key bytes used.
const CallLinkRootKeyMaxBytesForSHO = 16

// DeriveCallLinkSecretParams derives call link secret parameters from a root key.
// Only the first CallLinkRootKeyMaxBytesForSHO bytes of rootKey are used.
func DeriveCallLinkSecretParams(rootKey []byte) (*CallLinkSecretParams, error) {
	byteCount := CallLinkRootKeyMaxBytesForSHO
	if len(rootKey) < byteCount {
		byteCount = len(rootKey)
	}
	sho := zkcredential.NewShoHmacSha256Ext(
		"Signal_ZKGroup_20230419_CallLinkSecretParams_DeriveFromRootKey",
	)
	sho.AbsorbAndRatchet(rootKey[:byteCount])

	uidDomain := UIDEncryptionDomain{}
	kp, err := zkcredential.DeriveKeyPair(sho, uidDomain)
	if err != nil {
		return nil, &ZkGroupVerificationFailure{Context: "failed to derive call link uid enc key pair: " + err.Error()}
	}

	return &CallLinkSecretParams{
		UIDEncKeyPair: kp,
	}, nil
}

// GetPublicParams returns the public parameters for the call link.
func (s *CallLinkSecretParams) GetPublicParams() *CallLinkPublicParams {
	return &CallLinkPublicParams{
		UIDEncPublicKey: s.UIDEncKeyPair.PublicKey,
	}
}

// EncryptUID encrypts a user's service ID under the call link UID encryption
// key. DecryptUID recovers only ACIs.
func (s *CallLinkSecretParams) EncryptUID(userID ServiceID) *UUIDCiphertext {
	uid := NewUIDStructFromServiceID(userID)
	ct := s.UIDEncKeyPair.Encrypt(uid)
	return &UUIDCiphertext{Ciphertext: ct}
}

// DecryptUID decrypts a UUIDCiphertext to recover the original ServiceID.
// It recovers only ACIs and returns ErrVerificationFailure for anything else
// or when decryption fails.
// Mirrors Rust CallLinkSecretParams::decrypt_uid at
// rust/zkgroup/src/api/call_links/params.rs.
func (s *CallLinkSecretParams) DecryptUID(ct *UUIDCiphertext) (ServiceID, error) {
	m2, err := s.UIDEncKeyPair.DecryptToSecondPoint(ct.Ciphertext)
	if err != nil {
		return ServiceID{}, ErrVerificationFailure
	}

	uuidBytes, ok := LizardDecode(m2)
	if !ok {
		return ServiceID{}, ErrVerificationFailure
	}

	// Recover M1 = a1^{-1} * EA1 and match against ACI candidate.
	a1Inv := new(ristretto255.Scalar).Invert(s.UIDEncKeyPair.A1)
	decryptedM1 := new(ristretto255.Element).ScalarMult(a1Inv, ct.Ciphertext.EA1)
	aciSID := NewACI(uuidBytes)
	aciUID := NewUIDStructFromServiceID(aciSID)
	if decryptedM1.Equal(aciUID.M1) != 1 {
		return ServiceID{}, ErrVerificationFailure
	}
	return aciSID, nil
}

// CallLinkPublicParams contains the public parameters for a call link.
type CallLinkPublicParams struct {
	UIDEncPublicKey *zkcredential.PublicKey
}

var callLinkAuthCredentialLabel = []byte("20230421_Signal_CallLinkAuthCredential")
var createCallLinkCredentialLabel = []byte("20230413_Signal_CreateCallLinkCredential")

// callLinkRoomIDPoint derives a ristretto255 point from a room ID.
type callLinkRoomIDPoint struct {
	point *ristretto255.Element
}

func newCallLinkRoomIDPoint(roomID []byte) *callLinkRoomIDPoint {
	sho := zkcredential.NewShoHmacSha256Ext("20230413_Signal_CallLinkRoomId")
	sho.AbsorbAndRatchet(roomID)
	return &callLinkRoomIDPoint{point: sho.MustGetPoint()}
}

// AsPoint implements zkcredential.RevealedAttribute.
func (r *callLinkRoomIDPoint) AsPoint() *ristretto255.Element {
	return r.point
}

// CallLinkAuthCredentialResponse is the server's response for a call link auth
// credential.
type CallLinkAuthCredentialResponse struct {
	Proof *zkcredential.IssuanceProof
}

// newCallLinkAuthIssuanceBuilder returns the issuance proof builder that the
// issuing and the receiving side of a call link auth credential share.
func newCallLinkAuthIssuanceBuilder(
	userID ServiceID,
	redemptionTime Timestamp,
) (*zkcredential.IssuanceProofBuilder, error) {
	builder := zkcredential.NewIssuanceProofBuilder(callLinkAuthCredentialLabel)
	if err := builder.AddAttribute(NewUIDStructFromServiceID(userID)); err != nil {
		return nil, err
	}
	builder.AddPublicAttribute(redemptionTime)
	return builder, nil
}

// IssueCallLinkAuthCredential issues a call link auth credential for a user.
// randomness must be fresh for each call.
func IssueCallLinkAuthCredential(
	userID ServiceID,
	redemptionTime Timestamp,
	params *GenericServerSecretParams,
	randomness RandomnessBytes,
) (*CallLinkAuthCredentialResponse, error) {
	builder, err := newCallLinkAuthIssuanceBuilder(userID, redemptionTime)
	if err != nil {
		return nil, err
	}

	proof, err := builder.Issue(params.CredentialKey, randomness)
	if err != nil {
		return nil, err
	}

	return &CallLinkAuthCredentialResponse{Proof: proof}, nil
}

// ReceiveCallLinkAuthCredential validates and returns a CallLinkAuthCredential.
// It returns ErrVerificationFailure when redemptionTime is not day-aligned or
// the proof does not verify.
func ReceiveCallLinkAuthCredential(
	response *CallLinkAuthCredentialResponse,
	userID ServiceID,
	redemptionTime Timestamp,
	params *GenericServerPublicParams,
) (*CallLinkAuthCredential, error) {
	if !redemptionTime.IsDayAligned() {
		return nil, ErrVerificationFailure
	}

	builder, err := newCallLinkAuthIssuanceBuilder(userID, redemptionTime)
	if err != nil {
		return nil, err
	}

	credential, err := builder.Verify(params.CredentialKey, response.Proof)
	if err != nil {
		return nil, ErrVerificationFailure
	}

	return &CallLinkAuthCredential{Credential: credential}, nil
}

// CallLinkAuthCredential is a credential authenticating a user's access to a
// call link.
type CallLinkAuthCredential struct {
	Credential *zkcredential.Credential
}

// Present creates a presentation of this credential. userID and
// redemptionTime must be the ones the credential was issued for, or the
// presentation will not verify.
func (c *CallLinkAuthCredential) Present(
	userID ServiceID,
	redemptionTime Timestamp,
	serverParams *GenericServerPublicParams,
	callLinkParams *CallLinkSecretParams,
	randomness RandomnessBytes,
) (*CallLinkAuthCredentialPresentation, error) {
	uid := NewUIDStructFromServiceID(userID)
	builder := zkcredential.NewPresentationProofBuilder(callLinkAuthCredentialLabel)
	builder.AddAttribute(uid, callLinkParams.UIDEncKeyPair)

	proof, err := builder.Present(serverParams.CredentialKey, c.Credential, randomness)
	if err != nil {
		return nil, err
	}

	ct := callLinkParams.UIDEncKeyPair.Encrypt(uid)
	return &CallLinkAuthCredentialPresentation{
		Proof:          proof,
		Ciphertext:     ct,
		RedemptionTime: redemptionTime,
	}, nil
}

// CallLinkAuthCredentialPresentation is a presentation of a call link auth
// credential.
type CallLinkAuthCredentialPresentation struct {
	Proof          *zkcredential.PresentationProof
	Ciphertext     *zkcredential.Ciphertext
	RedemptionTime Timestamp
}

// Verify verifies this presentation. It returns the error from
// CheckAuthCredentialRedemptionTime when the redemption time is outside the
// window around currentTime, and zkcredential.ErrVerification when the proof
// does not verify.
func (p *CallLinkAuthCredentialPresentation) Verify(
	currentTime Timestamp,
	serverParams *GenericServerSecretParams,
	callLinkParams *CallLinkPublicParams,
) error {
	if err := CheckAuthCredentialRedemptionTime(p.RedemptionTime, currentTime); err != nil {
		return err
	}

	verifier := zkcredential.NewPresentationProofVerifier(callLinkAuthCredentialLabel)
	verifier.AddAttribute(
		p.Ciphertext,
		callLinkParams.UIDEncPublicKey,
	)
	verifier.AddPublicAttribute(p.RedemptionTime)

	return verifier.Verify(serverParams.CredentialKey, p.Proof)
}

// GetUserID returns the encrypted user ID.
func (p *CallLinkAuthCredentialPresentation) GetUserID() *UUIDCiphertext {
	return &UUIDCiphertext{Ciphertext: p.Ciphertext}
}

// CreateCallLinkCredentialRequestContext holds the state needed to process a
// create call link credential response.
type CreateCallLinkCredentialRequestContext struct {
	BlindedRoomID *zkcredential.BlindedPoint
	KeyPair       *zkcredential.BlindingKeyPair
}

// NewCreateCallLinkCredentialRequestContext creates a new request context.
// randomness must be fresh for each call. KeyPair holds a secret blinding key;
// erase it with KeyPair.Zeroize when the context is no longer needed.
func NewCreateCallLinkCredentialRequestContext(
	roomID []byte,
	randomness RandomnessBytes,
) (*CreateCallLinkCredentialRequestContext, error) {
	sho := zkcredential.NewShoHmacSha256Ext(
		"20230413_Signal_CreateCallLinkCredentialRequest",
	)
	sho.AbsorbAndRatchet(randomness[:])

	keyPair, err := zkcredential.GenerateBlindingKeyPair(sho)
	if err != nil {
		return nil, &ZkGroupVerificationFailure{Context: "failed to generate blinding key pair: " + err.Error()}
	}

	roomIDPoint := newCallLinkRoomIDPoint(roomID)
	blindedRoomID, err := keyPair.Blind(roomIDPoint, sho)
	if err != nil {
		return nil, &ZkGroupVerificationFailure{Context: "failed to blind room ID: " + err.Error()}
	}

	return &CreateCallLinkCredentialRequestContext{
		BlindedRoomID: blindedRoomID,
		KeyPair:       keyPair,
	}, nil
}

// GetRequest returns the request to send to the server.
func (ctx *CreateCallLinkCredentialRequestContext) GetRequest() *CreateCallLinkCredentialRequest {
	return &CreateCallLinkCredentialRequest{
		BlindedRoomID: ctx.BlindedRoomID,
		PublicKey:     ctx.KeyPair.PubKey,
	}
}

// CreateCallLinkCredentialRequest is the request sent to the server.
type CreateCallLinkCredentialRequest struct {
	BlindedRoomID *zkcredential.BlindedPoint
	PublicKey     *zkcredential.BlindingPublicKey
}

// newCreateCallLinkIssuanceBuilder returns the blinded issuance proof builder
// that the issuing and the receiving side of a create call link credential share.
func newCreateCallLinkIssuanceBuilder(
	userID ServiceID,
	timestamp Timestamp,
	blindedRoomID *zkcredential.BlindedPoint,
) (*zkcredential.BlindedIssuanceProofBuilder, error) {
	builder := zkcredential.NewIssuanceProofBuilder(createCallLinkCredentialLabel)
	builder.AddPublicAttribute(timestamp)
	if err := builder.AddAttribute(NewUIDStructFromServiceID(userID)); err != nil {
		return nil, err
	}

	blindedBuilder := zkcredential.NewBlindedIssuanceProofBuilder(builder)
	if err := blindedBuilder.AddBlindedRevealedAttribute(blindedRoomID.StripNonce()); err != nil {
		return nil, err
	}
	return blindedBuilder, nil
}

// Issue creates a blinded create call link credential. randomness must be
// fresh for each call.
func (r *CreateCallLinkCredentialRequest) Issue(
	userID ServiceID,
	timestamp Timestamp,
	params *GenericServerSecretParams,
	randomness RandomnessBytes,
) (*CreateCallLinkCredentialResponse, error) {
	blindedBuilder, err := newCreateCallLinkIssuanceBuilder(userID, timestamp, r.BlindedRoomID)
	if err != nil {
		return nil, err
	}

	proof, err := blindedBuilder.Issue(params.CredentialKey, r.PublicKey, randomness)
	if err != nil {
		return nil, err
	}

	return &CreateCallLinkCredentialResponse{
		Timestamp:         timestamp,
		BlindedCredential: proof,
	}, nil
}

// CreateCallLinkCredentialResponse is the server's response.
type CreateCallLinkCredentialResponse struct {
	Timestamp         Timestamp
	BlindedCredential *zkcredential.BlindedIssuanceProof
}

// Receive validates the response and returns a CreateCallLinkCredential. It
// returns ErrVerificationFailure when the response's timestamp is not
// day-aligned or the proof does not verify.
func (ctx *CreateCallLinkCredentialRequestContext) Receive(
	response *CreateCallLinkCredentialResponse,
	userID ServiceID,
	params *GenericServerPublicParams,
) (*CreateCallLinkCredential, error) {
	if !response.Timestamp.IsDayAligned() {
		return nil, ErrVerificationFailure
	}

	blindedBuilder, err := newCreateCallLinkIssuanceBuilder(userID, response.Timestamp, ctx.BlindedRoomID)
	if err != nil {
		return nil, err
	}

	credential, err := blindedBuilder.Verify(
		params.CredentialKey,
		ctx.KeyPair,
		response.BlindedCredential,
	)
	if err != nil {
		return nil, ErrVerificationFailure
	}

	return &CreateCallLinkCredential{
		Timestamp:  response.Timestamp,
		Credential: credential,
	}, nil
}

// CreateCallLinkCredential is a credential for creating a call link.
type CreateCallLinkCredential struct {
	Timestamp  Timestamp
	Credential *zkcredential.Credential
}

// Present creates a presentation of this credential.
func (c *CreateCallLinkCredential) Present(
	roomID []byte,
	userID ServiceID,
	serverParams *GenericServerPublicParams,
	callLinkParams *CallLinkSecretParams,
	randomness RandomnessBytes,
) (*CreateCallLinkCredentialPresentation, error) {
	uid := NewUIDStructFromServiceID(userID)
	encryptedUserID := callLinkParams.UIDEncKeyPair.Encrypt(uid)

	builder := zkcredential.NewPresentationProofBuilder(createCallLinkCredentialLabel)
	builder.AddAttribute(uid, callLinkParams.UIDEncKeyPair)
	builder.AddRevealedAttribute(newCallLinkRoomIDPoint(roomID))

	proof, err := builder.Present(serverParams.CredentialKey, c.Credential, randomness)
	if err != nil {
		return nil, err
	}

	return &CreateCallLinkCredentialPresentation{
		Timestamp: c.Timestamp,
		UserID:    encryptedUserID,
		Proof:     proof,
	}, nil
}

// CreateCallLinkCredentialPresentation is a presentation of a create call link
// credential.
type CreateCallLinkCredentialPresentation struct {
	UserID    *zkcredential.Ciphertext
	Timestamp Timestamp
	Proof     *zkcredential.PresentationProof
}

// Verify verifies this presentation. currentTime must be at or after the
// credential's timestamp and less than 30 hours after it, or it returns
// ErrVerificationFailure. It returns zkcredential.ErrVerification when the
// proof does not verify.
func (p *CreateCallLinkCredentialPresentation) Verify(
	roomID []byte,
	currentTime Timestamp,
	serverParams *GenericServerSecretParams,
	callLinkParams *CallLinkPublicParams,
) error {
	expiration, ok := p.Timestamp.CheckedAddSeconds(30 * 60 * 60) // 30 hours
	if !ok {
		return ErrVerificationFailure
	}

	if currentTime.EpochSeconds() < p.Timestamp.EpochSeconds() ||
		currentTime.EpochSeconds() >= expiration.EpochSeconds() {
		return ErrVerificationFailure
	}

	verifier := zkcredential.NewPresentationProofVerifier(createCallLinkCredentialLabel)
	verifier.AddPublicAttribute(p.Timestamp)
	verifier.AddAttribute(p.UserID, callLinkParams.UIDEncPublicKey)
	verifier.AddRevealedAttribute(newCallLinkRoomIDPoint(roomID))

	return verifier.Verify(serverParams.CredentialKey, p.Proof)
}

// GetUserID returns the encrypted user ID.
func (p *CreateCallLinkCredentialPresentation) GetUserID() *UUIDCiphertext {
	return &UUIDCiphertext{Ciphertext: p.UserID}
}

// SerializeCreateCallLinkCredentialRequest serializes a
// CreateCallLinkCredentialRequest to bytes with a leading reserved byte.
// The serialized form is: reserved(1) + BlindedRoomID(64) + BlindingPublicKey(32) = 97 bytes.
func SerializeCreateCallLinkCredentialRequest(r *CreateCallLinkCredentialRequest) []byte {
	inner := make([]byte, 0, 96)
	inner = append(inner, zkcredential.EncodeBlindedPoint(r.BlindedRoomID)...)
	inner = append(inner, zkcredential.EncodeBlindingPublicKey(r.PublicKey)...)
	return Serialize(inner)
}

// DeserializeCreateCallLinkCredentialRequest deserializes a
// CreateCallLinkCredentialRequest from the 97-byte form that
// SerializeCreateCallLinkCredentialRequest writes.
// Rust oracle: bincode reject_trailing_bytes() — no other length is accepted.
// rust/zkgroup/src/common/serialization.rs zkgroup_bincode_options().
// It returns *ZkGroupDeserializationFailure for a wrong length,
// *ErrUnexpectedReservedByte for a non-zero first byte, and
// *ZkGroupVerificationFailure for an invalid point.
func DeserializeCreateCallLinkCredentialRequest(data []byte) (*CreateCallLinkCredentialRequest, error) {
	if len(data) != 97 {
		return nil, &ZkGroupDeserializationFailure{TypeName: "CreateCallLinkCredentialRequest"}
	}
	if data[0] != 0x00 {
		return nil, &ErrUnexpectedReservedByte{Value: data[0]}
	}
	data = data[1:]

	blindedRoomID, err := zkcredential.DecodeBlindedPoint(data[0:64])
	if err != nil {
		return nil, &ZkGroupVerificationFailure{Context: "failed to decode blinded room ID: " + err.Error()}
	}

	publicKey, err := zkcredential.DecodeBlindingPublicKey(data[64:96])
	if err != nil {
		return nil, &ZkGroupVerificationFailure{Context: "failed to decode blinding public key: " + err.Error()}
	}

	return &CreateCallLinkCredentialRequest{
		BlindedRoomID: blindedRoomID,
		PublicKey:     publicKey,
	}, nil
}

// EncodeCreateCallLinkCredentialResponse serializes a CreateCallLinkCredentialResponse
// to the Rust bincode wire format.
//
// Layout (matches Rust CreateCallLinkCredentialResponse bincode/serde at
// rust/zkgroup/src/api/call_links/create_credential.rs:115-121):
//
//	[0x00]          reserved byte
//	[8 bytes LE]    timestamp (u64, little-endian per bincode with_fixint_encoding)
//	[variable]      BlindedIssuanceProof, with a u64 length before the poksho proof
func EncodeCreateCallLinkCredentialResponse(r *CreateCallLinkCredentialResponse) []byte {
	tsBytes := r.Timestamp.ToLeBytes()
	proof := zkcredential.EncodeBlindedIssuanceProofBincode(r.BlindedCredential)
	out := make([]byte, 0, 1+8+len(proof))
	out = append(out, 0x00) // reserved byte
	out = append(out, tsBytes[:]...)
	out = append(out, proof...)
	return out
}

// DecodeCreateCallLinkCredentialResponse deserializes a
// CreateCallLinkCredentialResponse from Rust bincode wire format.
// Returns ErrUnexpectedReservedByte if the first byte is not 0x00,
// ErrDataTooShort if the input ends before the proof, and
// ZkGroupDeserializationFailure for a malformed proof or trailing bytes.
func DecodeCreateCallLinkCredentialResponse(data []byte) (*CreateCallLinkCredentialResponse, error) {
	if len(data) < 1 {
		return nil, &ErrDataTooShort{}
	}
	if data[0] != 0x00 {
		return nil, &ErrUnexpectedReservedByte{Value: data[0]}
	}
	data = data[1:]

	if len(data) < 8 {
		return nil, &ErrDataTooShort{}
	}
	var tsBytes [8]byte
	copy(tsBytes[:], data[:8])
	ts := TimestampFromLeBytes(tsBytes)
	data = data[8:]

	proof, consumed, err := zkcredential.DecodeBlindedIssuanceProofBincode(data)
	if err != nil || consumed != len(data) {
		return nil, &ZkGroupDeserializationFailure{TypeName: "CreateCallLinkCredentialResponse"}
	}

	return &CreateCallLinkCredentialResponse{
		Timestamp:         ts,
		BlindedCredential: proof,
	}, nil
}
