package session

import "errors"

var (
	ErrDecryptionFailed = errors.New("session: decryption failed")

	ErrNilExporterStore          = errors.New("session: mls exporter store is nil")
	ErrExporterSecretUnavailable = errors.New("session: exporter secret not available")
	ErrInvalidCredentialIdentity = errors.New("session: invalid credential identity length")
	ErrNoActiveGroup             = errors.New("session: no active group")
	ErrInvalidVectorLength       = errors.New("session: invalid TLS vector length encoding")
	ErrProposalsTooShort         = errors.New("session: proposals payload too short")
	ErrProposalsTruncated        = errors.New("session: proposals vector truncated")
	ErrInvalidExternalSender     = errors.New("session: invalid external sender for joined welcome")
	ErrNoExternalSender          = errors.New("session: no external sender package available")
	ErrNoChannelID               = errors.New("session: no channel ID set")
	ErrNoPreCommitState          = errors.New("session: no pre-commit state to restore")
	ErrExpectedWelcome           = errors.New("session: expected Welcome in MLSMessage")
	ErrProposalsTooMany          = errors.New("session: too many proposal refs in revoke batch")
	ErrInvalidProposalRef        = errors.New("session: invalid proposal ref length")
	ErrNoActiveEpoch             = errors.New("session: no active E2EE epoch")
	ErrInlineProposalInCommit    = errors.New("session: commit contains inline proposals (DAVE requires only references)")
	ErrDuplicateGroupIdentity    = errors.New("session: duplicate user ID in group after commit")
	ErrMissingKeyRatchet         = errors.New("session: no send key ratchet under E2EE")

	// Deprecated: no longer returned.
	ErrProposalTooShort = errors.New("session: proposal too short")

	// Deprecated: no longer returned.
	ErrEmptyProposal = errors.New("session: empty marshaled proposal")

	// Deprecated: no longer returned.
	ErrNoCodecForSSRC = errors.New("session: no codec assigned for ssrc")
)

var (
	errSendFailed = errors.New("session: gateway send failed")
	errSuperseded = errors.New("session: send no longer wanted")

	errUnsupportedCipherSuite = errors.New("session: welcome uses an unsupported cipher suite")
	errWelcomePanic           = errors.New("session: mls-go panicked joining the welcome")
)
