package session

import (
	"testing"

	"github.com/disgoorg/godave"
	"github.com/thomas-vilte/dave-go/frame"
	"github.com/thomas-vilte/dave-go/mediakeys"
)

// decryptsWith reports whether f decrypts with r's key for f's generation.
func decryptsWith(t *testing.T, r *mediakeys.KeyRatchet, f []byte) bool {
	t.Helper()
	parsed, err := frame.Parse(f)
	if err != nil {
		t.Fatalf("frame.Parse: %v", err)
	}
	key, err := r.GetKey(parsed.TruncatedNonce >> 24)
	if err != nil {
		return false
	}
	_, _, err = frame.Decrypt(frame.DecryptParams{Ciphertext: f, Key: key})

	return err == nil
}

func ownSendRatchet(s *Session) *mediakeys.KeyRatchet {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.activeEpoch.senders[s.userID].ratchet
}

// A move or reconnect on the same session (select_protocol_ack) and a group
// reset (prepare_epoch(1)) both start a new MLS group. Before the new epoch
// activates, frames still go out with the old key (TestEncrypt_UsesRetainedAfterProtocolReset).
// Once it activates, nobody in the new group has the old key, so the next
// frame must use the new one with the nonce starting over. It used to keep
// the old key for the rest of the 10s retention: silence for every listener.
func TestEncrypt_NewGroupUsesNewKeyOnceActive(t *testing.T) {
	const ssrc = 42
	tests := []struct {
		name     string
		newGroup func(s *Session, extSender []byte)
	}{
		{name: "select_protocol_ack", newGroup: func(s *Session, extSender []byte) {
			s.SetChannelID(111111111)
			s.OnSelectProtocolAck(1)
			s.OnDaveMLSExternalSenderPackage(extSender)
		}},
		{name: "prepare_epoch(1)", newGroup: func(s *Session, _ []byte) {
			s.OnDavePrepareEpoch(1, 1)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			extSender := buildExternalSenderPackage(t)
			s := New("123456789", testCallbacks{})
			closeAtCleanup(t, s)
			s.SetChannelID(987654321)
			s.OnSelectProtocolAck(1)
			s.OnDaveMLSExternalSenderPackage(extSender)
			s.OnDavePrepareTransition(0, 1)
			s.AssignSsrcToCodec(ssrc, godave.CodecOpus)
			oldKey := ownSendRatchet(s)
			for range 3 {
				encryptFrame(t, s, ssrc, []byte("old group"))
			}

			tt.newGroup(s, extSender)
			if s.State().Ready {
				t.Fatal("precondition: the new group's epoch is not active yet")
			}
			if f := encryptFrame(t, s, ssrc, []byte("in between")); !decryptsWith(t, oldKey, f) {
				t.Fatal("before activation the frame should still use the old key")
			}

			s.OnDavePrepareTransition(0, 1)
			if !s.State().Ready {
				t.Fatal("precondition: the new group's epoch is active")
			}
			newKey := ownSendRatchet(s)
			f := encryptFrame(t, s, ssrc, []byte("new group"))

			if !decryptsWith(t, newKey, f) {
				t.Error("the first frame after activation does not decrypt with the new group's key")
			}
			if decryptsWith(t, oldKey, f) {
				t.Error("the first frame after activation still decrypts with the old group's key")
			}
			if c := s.sendCounter.Current(); c != 1 {
				t.Errorf("send counter = %d after the first frame, want 1", c)
			}
		})
	}
}
