package sniffing

import (
	"testing"

	"github.com/daeuniverse/dae/component/sniffing/internal/quicutils"
)

func TestIsQuicRaceReadyChecksUnsafeFlag(t *testing.T) {
	// A sniffer with a complete ClientHello header in quicCryptos must still
	// return false from IsQuicRaceReady when quicRaceUnsafe is set (e.g. a
	// coalesced non-Initial packet was seen).
	ch := make([]byte, 48)
	ch[0] = HandShakeType_Hello
	ch[1], ch[2], ch[3] = 0, 0, 44
	ch[4], ch[5] = Version_Tls1_2[0], Version_Tls1_2[1]

	s := &Sniffer{
		quicCryptos:    []*quicutils.CryptoFrameOffset{{UpperAppOffset: 0, Data: ch}},
		quicRaceUnsafe: false,
	}
	if !s.IsQuicRaceReady() {
		t.Fatal("expected IsQuicRaceReady() == true when safe and ClientHello complete")
	}
	s.quicRaceUnsafe = true
	if s.IsQuicRaceReady() {
		t.Fatal("expected IsQuicRaceReady() == false when quicRaceUnsafe is true")
	}
}
