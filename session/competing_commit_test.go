package session

import (
	"context"
	"crypto/ecdsa"
	"slices"
	"testing"

	"github.com/disgoorg/godave"
	"github.com/thomas-vilte/mls-go"
)

type competingCommitTest struct {
	*testing.T
	s       *Session
	peer    *mls.Client
	groupID []byte
	extPriv *ecdsa.PrivateKey
}

// newCompetingCommitTest returns a session and a peer in the same active group.
func newCompetingCommitTest(t *testing.T) *competingCommitTest {
	t.Helper()

	cb := &kpCapturingCallbacks{}
	s := New("123456789", cb)
	closeAtCleanup(t, s)
	s.SetChannelID(987654321)
	s.OnSelectProtocolAck(1)
	externalSenderPackage, extPriv := buildExternalSenderPackageWithKey(t)
	setExternalSenderPackage(t, s, externalSenderPackage)
	peer, groupID, welcome := newPeerGroupForExternalSender(t, cb.lastKeyPackage(), externalSenderPackage)
	s.OnDaveMLSWelcome(0, welcome)

	return &competingCommitTest{T: t, s: s, peer: peer, groupID: groupID, extPriv: extPriv}
}

// addProposal returns an Add for userID in the current epoch.
func (t *competingCommitTest) addProposal(userID string) []byte {
	t.Helper()
	t.s.AddUser(godave.UserID(userID))

	return addProposalBytesForUser(t.T, t.s, t.extPriv, userID)
}

// peerCommit has the peer commit the given proposals.
func (t *competingCommitTest) peerCommit(proposals ...[]byte) []byte {
	t.Helper()

	ctx := context.Background()
	for _, proposal := range proposals {
		if err := t.peer.ProcessPublicMessage(ctx, t.groupID, proposal); err != nil {
			t.Fatalf("peer.ProcessPublicMessage: %v", err)
		}
	}
	commit, _, err := t.peer.CommitPendingProposals(ctx, t.groupID)
	if err != nil {
		t.Fatalf("peer.CommitPendingProposals: %v", err)
	}

	return commit
}

func (t *competingCommitTest) requireMembers(want int) {
	t.Helper()

	if stats := t.s.Stats(); stats.CommitsFailed != 0 {
		t.Fatalf("CommitsFailed = %d, want 0", stats.CommitsFailed)
	}
	if got := memberCount(t.T, t.s); got != want {
		t.Fatalf("members = %d, want %d", got, want)
	}
}

func TestCompetingCommit_CoversQueuedProposal(t *testing.T) {
	ct := newCompetingCommitTest(t)
	first, second := ct.addProposal("222222222"), ct.addProposal("333333333")

	ct.s.OnDaveMLSProposals(buildProposalBatch(first))
	ct.s.OnDaveMLSProposals(buildProposalBatch(second))
	ct.s.OnDaveMLSPrepareCommitTransition(1, ct.peerCommit(first, second))

	ct.requireMembers(4)
}

func TestCompetingCommit_QueuedProposalRevoked(t *testing.T) {
	ct := newCompetingCommitTest(t)
	first, second := ct.addProposal("222222222"), ct.addProposal("333333333")

	ct.s.OnDaveMLSProposals(buildProposalBatch(first))
	ct.s.OnDaveMLSProposals(buildProposalBatch(second))
	ct.s.OnDaveMLSProposals(buildRevokeBatch(proposalRef(t, second)))
	ct.s.OnDaveMLSPrepareCommitTransition(1, ct.peerCommit(first))

	ct.requireMembers(3)
}

func TestCompetingCommit_CoversProposalsOfOneBatch(t *testing.T) {
	ct := newCompetingCommitTest(t)
	first, second := ct.addProposal("222222222"), ct.addProposal("333333333")

	ct.s.OnDaveMLSProposals(buildProposalBatch(slices.Concat(first, second)))
	ct.s.OnDaveMLSPrepareCommitTransition(1, ct.peerCommit(first, second))

	ct.requireMembers(4)
}

func TestProposals_SeveralInOneBatch(t *testing.T) {
	ct := newCompetingCommitTest(t)
	first, second, third := ct.addProposal("222222222"), ct.addProposal("333333333"), ct.addProposal("444444444")

	ct.s.OnDaveMLSProposals(buildProposalBatch(slices.Concat(first, second, third)))

	ct.requireMembers(5)
}

// A rejected proposal must not drop the others of its batch.
func TestProposals_OneOfTheBatchRejected(t *testing.T) {
	ct := newCompetingCommitTest(t)
	first, unexpected, third := ct.addProposal("222222222"), ct.addProposal("333333333"), ct.addProposal("444444444")
	ct.s.RemoveUser("333333333")

	ct.s.OnDaveMLSProposals(buildProposalBatch(slices.Concat(first, unexpected, third)))

	ct.requireMembers(4)
	if got := ct.s.Stats().ProposalsRejected; got != 1 {
		t.Fatalf("ProposalsRejected = %d, want 1", got)
	}
}

// The session's own commit was accepted, and the next epoch gets a proposal
// and another member's commit before execute_transition activates it.
func TestCompetingCommit_CoversProposalQueuedAfterOwnCommit(t *testing.T) {
	ct := newCompetingCommitTest(t)
	first := ct.addProposal("222222222")
	ct.s.OnDaveMLSProposals(buildProposalBatch(first))
	commit := ct.s.pendingCommitBytes
	if err := ct.peer.ProcessPublicMessage(context.Background(), ct.groupID, first); err != nil {
		t.Fatalf("peer.ProcessPublicMessage: %v", err)
	}
	if err := ct.peer.ProcessCommit(context.Background(), ct.groupID, commit); err != nil {
		t.Fatalf("peer.ProcessCommit: %v", err)
	}
	ct.s.OnDaveMLSPrepareCommitTransition(1, commit)

	second := ct.addProposal("333333333")
	ct.s.OnDaveMLSProposals(buildProposalBatch(second))
	ct.s.OnDaveMLSPrepareCommitTransition(2, ct.peerCommit(second))

	ct.requireMembers(4)
}
