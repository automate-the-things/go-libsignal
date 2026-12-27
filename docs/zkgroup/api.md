# zkgroup: API

> **Status: NORMATIVE** · Scope: go-libsignal · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This is the Go API of `pkg/zkgroup`. The behavior is in [engineering.md](engineering.md). `RandomnessBytes` is `[32]byte` and must come from `crypto/rand`, new for each call.

## Server parameters

```go
func GenerateServerSecretParams(randomness RandomnessBytes) (*ServerSecretParams, error)
func (s *ServerSecretParams) GetPublicParams() *ServerPublicParams
func (s *ServerSecretParams) GetEndorsementRootKeyPair() *EndorsementServerRootKeyPair
func (s *ServerSecretParams) Sign(randomness RandomnessBytes, message []byte) ([]byte, error)
func (p *ServerPublicParams) GetEndorsementPublicKey() *EndorsementPublicKey
func (e *EndorsementServerRootKeyPair) PublicKey() *EndorsementPublicKey

func GenerateGenericServerSecretParams(randomness RandomnessBytes) *GenericServerSecretParams
func (g *GenericServerSecretParams) GetPublicParams() *GenericServerPublicParams

func (pk *SignaturePublicKey) Verify(message, signature []byte) error
func CheckAuthCredentialRedemptionTime(redemptionTime Timestamp, currentTime Timestamp) error
```

```go
var randomness zkgroup.RandomnessBytes
defer clear(randomness[:])
if _, err := rand.Read(randomness[:]); err != nil {
	return err
}
params, err := zkgroup.GenerateServerSecretParams(randomness)
if err != nil {
	return err
}
publicParams := params.GetPublicParams()
```

The same randomness always gives the same secret parameters, so the example erases it on every path.

## Groups

```go
func NewGroupMasterKey(bytes GroupMasterKeyBytes) GroupMasterKey
func GenerateGroupSecretParams(randomness RandomnessBytes) (*GroupSecretParams, error)
func DeriveGroupSecretParams(masterKey GroupMasterKey) (*GroupSecretParams, error)

func (g *GroupSecretParams) GetMasterKey() GroupMasterKey
func (g *GroupSecretParams) GetGroupIdentifier() GroupIdentifierBytes
func (g *GroupSecretParams) GetPublicParams() *GroupPublicParams
func (g *GroupSecretParams) Zeroize()
func (g *GroupPublicParams) GetGroupIdentifier() GroupIdentifierBytes

func (g *GroupSecretParams) EncryptBlob(randomness [32]byte, plaintext []byte) ([]byte, error)
func (g *GroupSecretParams) EncryptBlobWithPadding(randomness [32]byte, plaintext []byte, paddingLen int) ([]byte, error)
func (g *GroupSecretParams) DecryptBlob(ciphertext []byte) ([]byte, error)
func (g *GroupSecretParams) DecryptBlobWithPadding(ciphertext []byte) ([]byte, error)

func (g *GroupSecretParams) EncryptServiceID(sid ServiceID) *UUIDCiphertext
func (g *GroupSecretParams) DecryptServiceID(ct *UUIDCiphertext) (ServiceID, error)
func (g *GroupSecretParams) EncryptProfileKey(profileKey *ProfileKey, userID ServiceID) *ProfileKeyCiphertext
func (g *GroupSecretParams) EncryptProfileKeyBytes(profileKeyBytes ProfileKeyBytes, userID ServiceID) *ProfileKeyCiphertext
func (g *GroupSecretParams) DecryptProfileKey(ct *ProfileKeyCiphertext, userID ServiceID) (*ProfileKey, error)
```

## Auth credentials

```go
func (s *ServerSecretParams) IssueAuthCredentialWithPniZkc(aci ServiceID, pni ServiceID, redemptionTime Timestamp, randomness RandomnessBytes) (*AuthCredentialWithPniZkcResponse, error)
func (pub *ServerPublicParams) ReceiveAuthCredentialWithPniZkc(aci ServiceID, pni ServiceID, redemptionTime Timestamp, response *AuthCredentialWithPniZkcResponse) (*AuthCredentialWithPniZkc, error)
func (pub *ServerPublicParams) CreateAuthCredentialWithPniZkcPresentation(credential *AuthCredentialWithPniZkc, groupSecretParams *GroupSecretParams, randomness RandomnessBytes) (*AuthCredentialWithPniZkcPresentation, error)
func (s *ServerSecretParams) VerifyAuthCredentialWithPniZkcPresentation(groupPublicParams *GroupPublicParams, presentation *AuthCredentialWithPniZkcPresentation, redemptionTime Timestamp) error

func (c *AuthCredentialWithPniZkc) Serialize() ([]byte, error)
func DeserializeAuthCredentialWithPniZkc(b []byte) (*AuthCredentialWithPniZkc, error)
func SerializeAuthCredentialWithPniZkcPresentation(p *AuthCredentialWithPniZkcPresentation) []byte
func DeserializeAnyAuthCredentialPresentation(data []byte) (*AnyAuthCredentialPresentation, error)
```

The verify function does not know the current time. Call `CheckAuthCredentialRedemptionTime` as well.

`AuthCredentialWithPniZkcPresentation` has the getters `ACICiphertextValue`, `PNICiphertextValue` and `RedemptionTime`. `AnyAuthCredentialPresentation` has `GetACICiphertext`, `GetPNICiphertext` and `GetRedemptionTime`.

| Type | Meaning |
|---|---|
| `AuthCredentialWithPniZkc` | Credential that binds ACI, PNI and redemption time |
| `AuthCredentialWithPniZkcResponse` | Issuance response of the server |
| `AuthCredentialWithPniZkcPresentation` | Presentation of the client |
| `AuthCredentialWithPni`, `AuthCredentialWithPniResponse` | Credential and response with a version tag |
| `AuthCredentialWithPniVersion` | The version tag. The only value is `AuthCredentialWithPniVersionZkc` (3) |
| `AnyAuthCredentialPresentation` | Parsed presentation with its version byte |

## Profile keys

```go
func GenerateProfileKey(randomness RandomnessBytes) *ProfileKey
func NewProfileKey(bytes ProfileKeyBytes) *ProfileKey
func (pk *ProfileKey) GetBytes() ProfileKeyBytes
func (pk *ProfileKey) GetCommitment(userID ServiceID) *ProfileKeyCommitment
func (pk *ProfileKey) GetProfileKeyVersion(userID ServiceID) *ProfileKeyVersion
func (v *ProfileKeyVersion) String() string
```

## Expiring profile key credentials

```go
func (pub *ServerPublicParams) CreateProfileKeyCredentialRequestContext(randomness RandomnessBytes, aci ServiceID, profileKey *ProfileKey) (*ProfileKeyCredentialRequestContext, error)
func (ctx *ProfileKeyCredentialRequestContext) GetRequest() *ProfileKeyCredentialRequest
func (s *ServerSecretParams) IssueExpiringProfileKeyCredential(randomness RandomnessBytes, request *ProfileKeyCredentialRequest, aci ServiceID, commitment *ProfileKeyCommitment, credentialExpirationTime Timestamp) (*ExpiringProfileKeyCredentialResponse, error)
func (pub *ServerPublicParams) ReceiveExpiringProfileKeyCredential(ctx *ProfileKeyCredentialRequestContext, response *ExpiringProfileKeyCredentialResponse, currentTime Timestamp) (*ExpiringProfileKeyCredential, error)
func (pub *ServerPublicParams) CreateExpiringProfileKeyCredentialPresentation(randomness RandomnessBytes, groupSecretParams *GroupSecretParams, credential *ExpiringProfileKeyCredential, presentationVersion byte) (*ExpiringProfileKeyCredentialPresentation, error)
func (s *ServerSecretParams) VerifyExpiringProfileKeyCredentialPresentation(groupPublicParams *GroupPublicParams, presentation *ExpiringProfileKeyCredentialPresentation, currentTime Timestamp, presentationVersion byte) error

func SerializeProfileKeyCredentialRequest(r *ProfileKeyCredentialRequest) []byte
func DeserializeProfileKeyCredentialRequest(data []byte) (*ProfileKeyCredentialRequest, error)
func SerializeProfileKeyCommitment(c *ProfileKeyCommitment) []byte
func DeserializeProfileKeyCommitment(data []byte) (*ProfileKeyCommitment, error)
func SerializeExpiringProfileKeyCredentialResponse(r *ExpiringProfileKeyCredentialResponse) []byte
func DeserializeExpiringProfileKeyCredentialResponse(data []byte) (*ExpiringProfileKeyCredentialResponse, error)
func SerializeExpiringProfileKeyCredentialPresentation(version byte, p *ExpiringProfileKeyCredentialPresentation) []byte
func DeserializeAnyProfileKeyCredentialPresentation(data []byte) (*AnyProfileKeyCredentialPresentation, error)

func (p *AnyProfileKeyCredentialPresentation) GetUUIDCiphertext() *UUIDCiphertext
func (p *AnyProfileKeyCredentialPresentation) GetProfileKeyCiphertext() *ProfileKeyCiphertext
func (p *AnyProfileKeyCredentialPresentation) GetExpirationTime() (Timestamp, bool)
func (p *AnyProfileKeyCredentialPresentation) ToStructurallyValidV1PresentationBytes() []byte
```

`ExpiringProfileKeyCredential` has the getters `GetExpirationTime` and `ACI`. `ExpiringProfileKeyCredentialPresentation` has `GetUUIDCiphertext`, `GetProfileKeyCiphertext` and `GetExpirationTime`.

`AnyProfileKeyCredentialPresentation` sets one of its fields `V1`, `V2`, `V3` and `V4`, as its `Version` says. The types `ProfileKeyCredentialPresentationV1` and `ProfileKeyCredentialPresentationV2` have only the getters `GetUUIDCiphertext` and `GetProfileKeyCiphertext`. The package parses these two versions but cannot verify them.

`SerializeExpiringProfileKeyCredentialPresentation` does not check `version`. Pass `PresentationVersion3` or `PresentationVersion4`, the same as when the presentation was made.

## Receipt credentials

```go
func (pub *ServerPublicParams) CreateReceiptCredentialRequestContext(randomness RandomnessBytes, receiptSerialBytes ReceiptSerialBytes) *ReceiptCredentialRequestContext
func (ctx *ReceiptCredentialRequestContext) GetRequest() *ReceiptCredentialRequest
func (s *ServerSecretParams) IssueReceiptCredential(randomness RandomnessBytes, request *ReceiptCredentialRequest, receiptExpirationTime Timestamp, receiptLevel ReceiptLevel) (*ReceiptCredentialResponse, error)
func (pub *ServerPublicParams) ReceiveReceiptCredential(ctx *ReceiptCredentialRequestContext, response *ReceiptCredentialResponse) (*ReceiptCredential, error)
func (pub *ServerPublicParams) CreateReceiptCredentialPresentation(randomness RandomnessBytes, receiptCredential *ReceiptCredential) (*ReceiptCredentialPresentation, error)
func (s *ServerSecretParams) VerifyReceiptCredentialPresentation(presentation *ReceiptCredentialPresentation) error

func SerializeReceiptCredentialPresentation(p *ReceiptCredentialPresentation) []byte
func DeserializeReceiptCredentialPresentation(data []byte) (*ReceiptCredentialPresentation, error)
```

`ReceiptCredential` and `ReceiptCredentialPresentation` have the getters `GetReceiptExpirationTime` and `GetReceiptLevel`. The presentation also has `GetReceiptSerialBytes`. After verification, the caller checks the expiration time and whether the serial was used before.

`ReceiptLevel` is a `uint64` that says what to redeem.

## Group send endorsements

```go
func DefaultExpiration(currentTime Timestamp) Timestamp
func ForExpiration(expiration Timestamp, rootKeyPair *zkcredential.ServerRootKeyPair) (*GroupSendDerivedKeyPair, error)
func IssueGroupSendEndorsements(memberCiphertexts []*UUIDCiphertext, keyPair *GroupSendDerivedKeyPair, randomness RandomnessBytes) (*GroupSendEndorsementsResponse, error)

func (r *GroupSendEndorsementsResponse) ReceiveWithCiphertexts(memberCiphertexts []*UUIDCiphertext, now Timestamp, rootPublicKey *zkcredential.ServerRootPublicKey) ([]*ReceivedEndorsement, error)
func (r *GroupSendEndorsementsResponse) ReceiveWithServiceIDs(serviceIDs []ServiceID, now Timestamp, rootPublicKey *zkcredential.ServerRootPublicKey, groupParams *GroupSecretParams) ([]*ReceivedEndorsement, error)

func CombineGroupSendEndorsements(endorsements []*GroupSendEndorsement) *GroupSendEndorsement
func (e *GroupSendEndorsement) Remove(other *GroupSendEndorsement) *GroupSendEndorsement
func (e *GroupSendEndorsement) ToToken(keyPair *zkcredential.KeyPair) *GroupSendToken
func (e *GroupSendEndorsement) Compress() *CompressedGroupSendEndorsement
func (e *CompressedGroupSendEndorsement) Decompress() (*GroupSendEndorsement, error)

func (t *GroupSendToken) IntoFullToken(expiration Timestamp) *GroupSendFullToken
func (t *GroupSendFullToken) GetExpiration() Timestamp
func (t *GroupSendFullToken) Verify(userIDs []ServiceID, now Timestamp, keyPair *GroupSendDerivedKeyPair) error

func SerializeGroupSendEndorsementsResponse(r *GroupSendEndorsementsResponse) []byte
func DeserializeGroupSendEndorsementsResponse(data []byte) (*GroupSendEndorsementsResponse, error)
```

To verify a token, derive the key pair from the expiration in that token:

```go
keyPair, err := zkgroup.ForExpiration(token.GetExpiration(), rootKeyPair)
if err != nil {
	return err
}
err = token.Verify(userIDs, now, keyPair)
```

| Type | Meaning |
|---|---|
| `GroupSendDerivedKeyPair` | Derived key pair and its expiration |
| `GroupSendEndorsementsResponse` | Endorsements and their expiration |
| `ReceivedEndorsement` | One endorsement, compressed and decompressed |
| `GroupSendToken`, `GroupSendFullToken` | Token without and with its expiration |

## Backup auth credentials

```go
func NewBackupAuthCredentialRequestContext(backupKey [32]byte, aci ServiceID) (*BackupAuthCredentialRequestContext, error)
func (ctx *BackupAuthCredentialRequestContext) GetRequest() *BackupAuthCredentialRequest
func (r *BackupAuthCredentialRequest) Issue(redemptionTime Timestamp, backupLevel BackupLevel, credentialType BackupCredentialType, params *GenericServerSecretParams, randomness RandomnessBytes) (*BackupAuthCredentialResponse, error)
func (ctx *BackupAuthCredentialRequestContext) Receive(response *BackupAuthCredentialResponse, params *GenericServerPublicParams, expectedRedemptionTime Timestamp) (*BackupAuthCredential, error)
func (c *BackupAuthCredential) Present(serverParams *GenericServerPublicParams, randomness RandomnessBytes) (*BackupAuthCredentialPresentation, error)
func (p *BackupAuthCredentialPresentation) Verify(currentTime Timestamp, serverParams *GenericServerSecretParams) error

func SerializeBackupAuthCredentialRequest(r *BackupAuthCredentialRequest) []byte
func DeserializeBackupAuthCredentialRequest(data []byte) (*BackupAuthCredentialRequest, error)
func SerializeBackupAuthCredentialResponse(r *BackupAuthCredentialResponse) []byte
func DeserializeBackupAuthCredentialResponse(data []byte) (*BackupAuthCredentialResponse, error)
func SerializeBackupAuthCredentialPresentation(p *BackupAuthCredentialPresentation) []byte
func DeserializeBackupAuthCredentialPresentation(data []byte) (*BackupAuthCredentialPresentation, error)
```

`BackupAuthCredential` and `BackupAuthCredentialPresentation` have the getters `GetBackupID`, `GetBackupLevel` and `GetCredentialType`.

| Type | Values |
|---|---|
| `BackupLevel` | `BackupLevelFree` (200), `BackupLevelPaid` (201) |
| `BackupCredentialType` | `BackupCredentialTypeMessages` (1), `BackupCredentialTypeMedia` (2) |
| `BackupID` | 16 bytes |

## Call link credentials

```go
func DeriveCallLinkSecretParams(rootKey []byte) (*CallLinkSecretParams, error)
func (s *CallLinkSecretParams) GetPublicParams() *CallLinkPublicParams
func (s *CallLinkSecretParams) EncryptUID(userID ServiceID) *UUIDCiphertext
func (s *CallLinkSecretParams) DecryptUID(ct *UUIDCiphertext) (ServiceID, error)
```

Auth credential:

```go
func IssueCallLinkAuthCredential(userID ServiceID, redemptionTime Timestamp, params *GenericServerSecretParams, randomness RandomnessBytes) (*CallLinkAuthCredentialResponse, error)
func ReceiveCallLinkAuthCredential(response *CallLinkAuthCredentialResponse, userID ServiceID, redemptionTime Timestamp, params *GenericServerPublicParams) (*CallLinkAuthCredential, error)
func (c *CallLinkAuthCredential) Present(userID ServiceID, redemptionTime Timestamp, serverParams *GenericServerPublicParams, callLinkParams *CallLinkSecretParams, randomness RandomnessBytes) (*CallLinkAuthCredentialPresentation, error)
func (p *CallLinkAuthCredentialPresentation) Verify(currentTime Timestamp, serverParams *GenericServerSecretParams, callLinkParams *CallLinkPublicParams) error
func (p *CallLinkAuthCredentialPresentation) GetUserID() *UUIDCiphertext

func SerializeCallLinkAuthCredentialPresentation(p *CallLinkAuthCredentialPresentation) []byte
func DeserializeCallLinkAuthCredentialPresentation(data []byte) (*CallLinkAuthCredentialPresentation, error)
```

Create credential:

```go
func NewCreateCallLinkCredentialRequestContext(roomID []byte, randomness RandomnessBytes) (*CreateCallLinkCredentialRequestContext, error)
func (ctx *CreateCallLinkCredentialRequestContext) GetRequest() *CreateCallLinkCredentialRequest
func (r *CreateCallLinkCredentialRequest) Issue(userID ServiceID, timestamp Timestamp, params *GenericServerSecretParams, randomness RandomnessBytes) (*CreateCallLinkCredentialResponse, error)
func (ctx *CreateCallLinkCredentialRequestContext) Receive(response *CreateCallLinkCredentialResponse, userID ServiceID, params *GenericServerPublicParams) (*CreateCallLinkCredential, error)
func (c *CreateCallLinkCredential) Present(roomID []byte, userID ServiceID, serverParams *GenericServerPublicParams, callLinkParams *CallLinkSecretParams, randomness RandomnessBytes) (*CreateCallLinkCredentialPresentation, error)
func (p *CreateCallLinkCredentialPresentation) Verify(roomID []byte, currentTime Timestamp, serverParams *GenericServerSecretParams, callLinkParams *CallLinkPublicParams) error
func (p *CreateCallLinkCredentialPresentation) GetUserID() *UUIDCiphertext

func SerializeCreateCallLinkCredentialRequest(r *CreateCallLinkCredentialRequest) []byte
func DeserializeCreateCallLinkCredentialRequest(data []byte) (*CreateCallLinkCredentialRequest, error)
func EncodeCreateCallLinkCredentialResponse(r *CreateCallLinkCredentialResponse) []byte
func DecodeCreateCallLinkCredentialResponse(data []byte) (*CreateCallLinkCredentialResponse, error)
func SerializeCreateCallLinkCredentialPresentation(p *CreateCallLinkCredentialPresentation) []byte
func DeserializeCreateCallLinkCredentialPresentation(data []byte) (*CreateCallLinkCredentialPresentation, error)
```

`DeserializeCreateCallLinkCredentialRequest` takes the bytes without the reserved byte. Pass the output of `SerializeCreateCallLinkCredentialRequest` through `Deserialize` first.

`CallLinkSecretParams` holds a UID encryption key pair. `CallLinkPublicParams` holds its public key.

## Common types

```go
func NewACI(uuid [UUIDLen]byte) ServiceID
func NewPNI(uuid [UUIDLen]byte) ServiceID
func (s ServiceID) Bytes() [UUIDLen]byte
func (s ServiceID) ServiceIdBinary() []byte

func NewTimestamp(epochSeconds uint64) Timestamp
func TimestampFromTime(t time.Time) Timestamp
func TimestampFromLeBytes(b [8]byte) Timestamp
func (t Timestamp) EpochSeconds() uint64
func (t Timestamp) ToTime() time.Time
func (t Timestamp) AddSeconds(s uint64) Timestamp
func (t Timestamp) SubSeconds(s uint64) Timestamp
func (t Timestamp) CheckedAddSeconds(s uint64) (Timestamp, bool)
func (t Timestamp) CheckedSubSeconds(s uint64) (Timestamp, bool)
func (t Timestamp) IsDayAligned() bool
func (t Timestamp) SaturatingSecondsSince(before Timestamp) uint64
func (t Timestamp) ToBeBytes() [8]byte
func (t Timestamp) ToLeBytes() [8]byte
func (t Timestamp) HashInto(sho *zkcredential.ShoExt)

func Serialize(data []byte) []byte
func Deserialize(data []byte) ([]byte, error)
```

`IsDayAligned` is true if the seconds are a multiple of 86400. `SaturatingSecondsSince` returns 0 if `before` is after the timestamp.

| Name | Meaning |
|---|---|
| `ServiceIDType` | Kind of a `ServiceID`: `ServiceIDTypeACI` (0) or `ServiceIDTypePNI` (1) |
| `ProfileKeyVersionBytes`, `AESKeyBytes` | 32-byte arrays |
| `ProfileKeyVersionEncodedBytes` | 64 bytes, the hexadecimal text of a profile key version |
| `SignatureBytes`, `NotarySignatureBytes` | 64-byte arrays. `Sign` returns a slice, not these types |
| `PresentationVersionByte1` to `PresentationVersionByte4` | The values of `PresentationVersion1` to `PresentationVersion4` as typed `byte` constants |

`pkg/zkgroup/constants.go` also exports the lengths of the serialized types of the Rust library, for example `UUIDCiphertextLen`, and three attribute counts, for example `NumAuthCredAttributes`. The package has no serializer for some of these types.

Each error variable of the package has an exported type with the same name and the suffix `Type`, for example `ErrVerificationFailureType`. Compare with the variable, not with the type.

## Building blocks

`pkg/zkgroup/crypto.go` also exports the parts that the credentials are made of. Most callers do not need them.

```go
func GenerateSignatureKeyPair(sho *zkcredential.ShoExt) (*SignatureKeyPair, error)
func (kp *SignatureKeyPair) GetPublicKey() *SignaturePublicKey
func (kp *SignatureKeyPair) Sign(message, randomness []byte) ([]byte, error)
func (kp *SignatureKeyPair) Zeroize()

func NewUIDStructFromServiceID(sid ServiceID) *UIDStruct
func (u *UIDStruct) Serialize() []byte
func DeserializeUIDStruct(data []byte) (*UIDStruct, error)
func (u *UIDStruct) AsPoints() [2]*ristretto255.Element
func NewProfileKeyStruct(profileKeyBytes ProfileKeyBytes, uidBytes UIDBytes) *ProfileKeyStruct
func (pk *ProfileKeyStruct) AsPoints() [2]*ristretto255.Element

func LizardEncode(data [16]byte) *ristretto255.Element
func LizardDecode(point *ristretto255.Element) ([16]byte, bool)
func Decode253Bits(point *ristretto255.Element) (mask uint8, candidates [8][32]byte, ok bool)

func GenerateProfileKeyCommitmentSystemParams() *ProfileKeyCommitmentSystemParams
func NewProfileKeyCommitmentWithSecretNonce(profileKey *ProfileKeyStruct, uidBytes UIDBytes) *ProfileKeyCommitmentWithSecretNonce
func (c *ProfileKeyCommitmentWithSecretNonce) GetCommitment() *ProfileKeyCommitmentInternal

func NewReceiptStruct(serialBytes ReceiptSerialBytes, expirationTime Timestamp, level ReceiptLevel) *ReceiptStruct
func (r *ReceiptStruct) CalcM1() *ristretto255.Scalar
func CalcReceiptM1(expirationTime Timestamp, level ReceiptLevel) *ristretto255.Scalar
func ConvertToPointsReceiptStruct(receipt *ReceiptStruct) []*ristretto255.Element
func ConvertToPointM2ReceiptSerialBytes(receiptSerialBytes ReceiptSerialBytes) *ristretto255.Element

func NewTimestampStruct(ts Timestamp) *TimestampStruct
func (ts *TimestampStruct) CalcM() *ristretto255.Scalar
func CalcTimestampM(ts Timestamp) *ristretto255.Scalar
```

`UIDEncryptionDomain` and `ProfileKeyEncryptionDomain` name the two encryption domains. Each has the methods `ID() string` and `Ga() [2]*ristretto255.Element`. `ReceiptCredentialPresentation.GetReceiptStruct` returns the revealed values as a `*ReceiptStruct`.

`UIDEncryptionKeyPair`, `UIDEncryptionPublicKey` and `UIDEncryptionCiphertext` are aliases of `KeyPair`, `PublicKey` and `Ciphertext` in `pkg/zkcredential`. The three `ProfileKeyEncryption` names are aliases of the same types.

`UIDStructLen` (80) is the length of a serialized `UIDStruct`. `LegacyCredentialConfig` holds the storage length and the attribute count of a credential key pair. The six `Legacy...CredentialConfig` variables hold the values that `GenerateServerSecretParams` uses.
