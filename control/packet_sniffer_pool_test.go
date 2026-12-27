/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/sniffing"
	"github.com/daeuniverse/outbound/pool"
)

var testPacketSnifferData = []string{
	"cc0000000108e8da6ed9f385c987000044d026f109c2764c22f0ea2656550ea03e832d0ed5113eff115f2a057f77655cf5bbbb69fc98f7f70a3f407e0d94f37960c5ba5bd95a2df75f6f25020c2f2f21ddf9db5266bb4293991d58efec945468a820c61b743ca4b73663c3adcda58dee75607c5465e255b58477069a928687789c18c2ccb53911a47d64b83d5b58398ee4fd58f4f88f78788d5594218730cab9db3bac2fbfb947f2cb4eafb5e2964fce361042c622dfa7130afaf0e9d391ffc3aba2f5ee2f5c4d0dfaae0d71db2b3d7fab6dbccbb63d7961ddab55711d5a1beacf00ce5a82030a2c79c4ea65a2762f3b8e5f8fec8f6963b1a42c0f8a8d863225b2d6e7a15e9758e43095459e3d7ff88dc276605452b10de95a8795fe9952eb0b1eb200465ca9b00f98e2c4ad6a2a2e2bff2e2430438241525e1d16d5423c2262134a97056b7e86d5eb7eb2ac546086a3b8d7a97bc2263fa9a8b46f4b7d31cad63762c17a653b89593434aecf7a5e8fc169cfb5aa4a47e78ee817e115feceb9b68b29da6e15c647b7528980fb7cdc7c9ca660871228d0367f030f658d19ddddefe55908a2ec4ef5f5d89ec5aebee33f88a116c2857f7d1a2fd98321f28468a93938da406a68e4e660f0668fe49118812d5264073f28a8aa800c5970ef3f6fb4f0e9e4e48510700a5465c92886c50f2c6af570075f29f6a80636171f73d91864583d2d199e39b18623ee0cb489b449838bd9f7cd67ccc3e38f1b5a3ce08814f979f94db45cdcfa39a475e3efc4847def8e8e4c707a88d2f486fc85e10910ab0f1bbeb40468af777ff2bb0e655f1a006cde0d2e2ae036dafe60f110e859543699e0c9aa47eefa53d792b3cbcfa11ea1d3b55d3629de0345517d47f4e4c801104b81710ad28cd8611e150a1fc32160cb784cfcfdd908052cd43969b27929013edd2b0f3cd914590a32b2f99d4fc88873838b6fa0ec1450adb95f395988998801e85319fa448925ba767e3191df2b5b0983990beb4127216c93291a94463b453a4972c9a974742b0b22c935f4235c350120b6cf8296fc6d3c2812f74a17acf334e3c34ff9988f980e0cfff737a8b1a03508f47d8bf3748fbb5bd5ad7f1f47120c3a33822612f3a614aae7fe536b73db814aa4aac4b685aa1e7357309cf921b931113624881ce764feeff3292d2d794c6fa76529f3da8e6327e8f28aafe8b675a80ae3f478c65f1bf8fd7f2b140fea130dfa55982f0b0fcd61b42c8b2ea27a2b8bb44511eb44c1416ac16698f0ddb739e3d773f2afdd35bcfed0ffd7966aa3e727f8f08d02cab8d034a7ae363e42c9089901ddee147c98a856df4e5dcfeeb2f72e9edb12da513f32d99e1c653f4503e9a7f7fee1f4724ce9d6d530485362d993cb3bc4faff683327a02aee6f004bd9f98a8a4841091d48f5cd27af46431c66e68007750be57361e293650a0ae9fc9fa82ddf4483663c9805dc6e4a9b43529c0b2267cc3c0fb9084378acbda4962150a73e0c1b5aef6e40538d2630d8dbc2b084f9a53079cc73484906b7ad4a5021f280baf276a01b0fcea57d5c4284364f4d795645fc7bd8bb7d00021af924b75829e8a936e153676a182803537a23c76fee7c881e8063751ca0f5a585481b9077e9593734f9997e78b79ba38f6e13a1b631106a2ceddafdf51110b8bf07ec9337024355088d0bb3de2d46a03d3e3e7362b8b815613e36d746e5a9992f8e62ad5257e5798bd49b1a62717f02151b75a18e051df1292191d4",
	"ce0000000108e8da6ed9f385c987000044d0f34f94dcc26b99261ea264742abe4e552a146e16e89e4b7ef0ab3d6f3a34227b59742e4ba83a1e18cea494d2f67e469be4a7ff01334b151e9b7ca63b53735008eecc1f5c618419982292eca5731bb163ba81c1300e0bb99f2536d89ab0faf2dbd37ebfdb3d71f7343296a2190914bda556b8f9ccf5219964eb3cd373966fcfaca8a4735fb59fbaf69bbbdfc3a81b11570bb81fd3f5ef780fb7036e0666b997b0f4ed3305b68eafa1a99b3c8a6a2142ad9fe1e6b0a0eade6ace92b57416d4bf68fa2e9295bfc22757b0542ce91c8af3f547ef0ad385788db230a50158a0009fd95a7e8ee6e0dd11d6f9a906cbe8117e85bd507cdbd8f1a5a6cabf2617de7227d1ae8a8c6086b8ec325df90c0e16b37b4ed0ce617a00c7598a21924a19aec1b08c31b69430b23eefbe555ca2433431d28a4ffec548e463e8e6363b6b4fe9b8477c686c393571273c30b2e1785261faa0fd6f560c12418b27cd0491e013db5a8b3294e01a46a6e4c6b52e32756ab4be6f4ebc886c0c472d63f117ce30115182a97f1308c7f28989ce301cabced825154b0f4fa3bf4a55ce2f384ff11d9cbc0460d69db363664f92dc014bdb771b9b1e1ab6672c6da71c90aa514dcdc3a4ce45298bf9e5a395ebac3dff2a738c4b4690ee06fdab572a277addac7035d94afe794df05da75a56c79c37f42de1d727dc65e3060d9331e2fc82de2d7cef6cb9ae46f648b9930593975c35960b24deb770d5ee4332f8f57a05503399ca7bfdf7207f66a0f73d6b53269a944d5a3043b225adddfdd29d20ea8f500bb09ea3bb724083dd29ea8839e8192c4360ba3c5a6db0d695af5d357d6c4ed94aa28305033629201689764189774bbd4f0ae41b878b8f29a0fe0e124075ea08c5054871506a05be2f90e9ec0c2db48c0780580312e9ff4071054386e4206841f575f7ca06c228f7ee11e2333d08652b9b4f0b97f473a46a3d79c4f9a3416fb20fdbd88cacfa36f06fe1d73618195c6f0bf759a77c6a16b7e271c6cdb672ea53f6edfac860fcaf03313564abde1f66bca441d844d289a9e1025711c284f2c7c805353f2a89e9aeb52e3f452e879f0fafcdc0b48a0676afcf617a85037d991762664f6db64847eff2308447c4e8ea6688838bb7237a5fdfe0f1695afaa0bbb821b0004585adf151b029bd3458e28ba49dfc17eef1d2dd14ccda88d0848d4cd36d33cc5bab173c2448785ec1bdabc8873c904b95d7847d1b89857f2c7e078c6e2eb96029aa91c077e0efcf7b2ed2f30c7abc12189627793c7870dc0e70342cc27402ee1d6dec5ceea0ca06159002ea14a20c63b85689ed1840f404e46cb83d91c5e02f3ed938462364d3349f689310234083f7044e4b338ac54bed94530640d684c9688651b915d8c8895ef0f05f376292871b589751ac5b233e3d85572bb0c11bbbe91cc49a4ef0422f2676a2f3cc62bc88dbb7acf03cb5e847e976bfca6a90b9cee743ea77be5472ef162ff101c6873043df94c53c252840fd6a2662018f0897a06cd215997d6050917876500796fef718957212c773c39d1c7b839931af1e7dfae6e2c1d2251e78896521bb35b20057bad77df85aaed90288c17edb081398815e47239aeb77293a02a61a5125109fc3953593233fa83c17770a815fad7831c1b8647c6089ec621ee774a12a714def498d4335d0bb8a4a6a3dddead8ddb1176f58218477d55317df88cd2ca5a06b72679cf2ff7253ebd76a5ed3",
}

func registerTestPacketSniffer(mgr *PacketSnifferPool, key PacketSnifferKey, opts *PacketSnifferOptions) *PacketSniffer {
	mgr.Register(key, sniffing.NewPacketSniffer(nil), opts)
	return mgr.Get(key)
}

func removeTestPacketSniffer(mgr *PacketSnifferPool, key PacketSnifferKey) {
	if qs := mgr.Get(key); qs != nil {
		qs.Mu.Lock()
		mgr.removeLocked(key, qs)
		qs.Mu.Unlock()
	}
}

func TestPacketSniffer_Normal(t *testing.T) {
	mgr := NewPacketSnifferPool()
	key := PacketSnifferKey{
		Src: netip.MustParseAddrPort("1.1.1.1:1111"),
		Dst: netip.MustParseAddrPort("2.2.2.2:2222"),
	}
	defer removeTestPacketSniffer(mgr, key)
	sniffer := registerTestPacketSniffer(mgr, key, nil)
	for _, _data := range testPacketSnifferData {
		data, _ := hex.DecodeString(_data)
		sniffer.AppendData(data)
		domain, err := sniffer.SniffUdp()
		if err != nil && !sniffing.IsSniffingError(err) {
			t.Fatal(err)
		}
		if sniffer.NeedMore() {
			continue
		}
		t.Log(domain)
		return
	}
	t.Fatal("not found")
}

func TestPacketSniffer_Mismatched(t *testing.T) {
	mgr := NewPacketSnifferPool()
	key := PacketSnifferKey{
		Src: netip.MustParseAddrPort("1.1.1.1:1111"),
		Dst: netip.MustParseAddrPort("2.2.2.2:2222"),
	}
	defer removeTestPacketSniffer(mgr, key)
	for _, _data := range testPacketSnifferData {
		data, _ := hex.DecodeString(_data)
		if len(data) < 100 {
			continue
		}
		// Split the data into two parts to ensure NeedMore is triggered.
		part1 := data[:len(data)/2]
		part2 := data[len(data)/2:]

		sniffer1 := registerTestPacketSniffer(mgr, key, nil)
		sniffer1.AppendData(part1)
		_, _ = sniffer1.SniffUdp()

		if sniffer1.NeedMore() {
			sniffer1.AppendData(part2)
			domain, err := sniffer1.SniffUdp()
			if err != nil && !sniffing.IsSniffingError(err) {
				t.Fatal(err)
			}
			t.Log(domain)
		} else {
			t.Log("part1 was enough, skipping split test for this entry")
		}
		return
	}
}

// TestPacketSniffer_ExpireWaitsForInFlightSniff pins the locking invariant of
// PacketSnifferPool.expire: the timer path must not close a sniffer while a
// sniff is in flight. Closing concurrently with a sniff could close the same
// *quicutils.Keys twice, double-putting its pooled key buffers and aliasing
// unrelated future pool consumers.
func TestPacketSniffer_ExpireWaitsForInFlightSniff(t *testing.T) {
	mgr := NewPacketSnifferPool()
	key := PacketSnifferKey{
		Src: netip.MustParseAddrPort("10.0.0.1:1000"),
		Dst: netip.MustParseAddrPort("10.0.0.2:443"),
	}
	qs := registerTestPacketSniffer(mgr, key, &PacketSnifferOptions{Ttl: time.Hour})
	defer qs.deadlineTimer.Stop()

	// Simulate an in-flight sniff: expire must block on Mu, not close.
	qs.Mu.Lock()
	done := make(chan struct{})
	go func() {
		mgr.expire(key, qs)
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("expire closed the sniffer while a sniff was in flight (Mu not honored)")
	case <-time.After(100 * time.Millisecond):
	}
	qs.Mu.Unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("expire did not complete after Mu was released")
	}
	if mgr.Get(key) != nil {
		t.Fatal("sniffer still registered after expire")
	}
}

// TestPacketSniffer_ExpireRaceStress hammers expire against an in-flight
// sniffing loop; run under -race it must report no data race on quicKeys.
func TestPacketSniffer_ExpireRaceStress(t *testing.T) {
	data, _ := hex.DecodeString(testPacketSnifferData[0])
	for range 50 {
		mgr := NewPacketSnifferPool()
		key := PacketSnifferKey{
			Src: netip.MustParseAddrPort("10.1.0.1:1000"),
			Dst: netip.MustParseAddrPort("10.1.0.2:443"),
		}
		qs := registerTestPacketSniffer(mgr, key, &PacketSnifferOptions{Ttl: time.Hour})

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 10 {
				_qs := mgr.Get(key)
				if _qs == nil {
					return
				}
				_qs.Mu.Lock()
				_qs.AppendData(data)
				_, _ = _qs.SniffUdp()
				_qs.Mu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			mgr.expire(key, qs)
		}()
		wg.Wait()
		qs.deadlineTimer.Stop()
	}
}

// TestPacketSniffer_DataSurvivesBufferGrowth pins Sniffer.AppendData + Data
// across PooledBuffer growth: when the second datagram forces PooledBuffer to
// reallocate and return its previous backing array to the shared pool, Data()
// must still return the exact bytes of earlier datagrams rather than stale
// slices aliasing recycled memory.
func TestPacketSniffer_DataSurvivesBufferGrowth(t *testing.T) {
	pkt1 := bytes.Repeat([]byte{0x11}, 1200)
	pkt2 := bytes.Repeat([]byte{0x22}, 1200)

	s := sniffing.NewPacketSniffer(nil)
	defer s.Close()
	s.AppendData(pkt1)
	s.AppendData(pkt2)

	// Poison recycled buffers in the 2 KiB / 4 KiB classes.
	for _, sz := range []int{1024, 2048, 4096} {
		var held [][]byte
		for range 16 {
			b := pool.GetBuffer(sz)
			for i := range b {
				b[i] = 0xAA
			}
			held = append(held, b)
		}
		for _, b := range held {
			pool.PutBuffer(b)
		}
	}

	got := s.Data()
	if len(got) != 3 {
		t.Fatalf("len(Data()) = %d, want 3", len(got))
	}
	if !bytes.Equal(got[1], pkt1) {
		t.Fatalf("Data()[1] corrupted after PooledBuffer growth")
	}
	if !bytes.Equal(got[2], pkt2) {
		t.Fatalf("Data()[2] corrupted after PooledBuffer growth")
	}
}

// TestSniffPkt_PendingOwnedAfterReclaim verifies that sniffingResult.pending
// does not alias sniffer.buf after sniffPkt reclaims the sniffer on completion.
func TestSniffPkt_PendingOwnedAfterReclaim(t *testing.T) {
	pkt1, err := hex.DecodeString(testPacketSnifferData[0])
	if err != nil {
		t.Fatalf("decode pkt1: %v", err)
	}
	pkt2, err := hex.DecodeString(testPacketSnifferData[1])
	if err != nil {
		t.Fatalf("decode pkt2: %v", err)
	}

	cp := &ControlPlane{runtimeStore: &runtimeConfigStore{}}
	cp.runtimeStore.store(&globalRuntime{udpSniffPorts: []uint16{443}})

	key := PacketSnifferKey{
		Src: netip.MustParseAddrPort("10.2.0.1:50000"),
		Dst: netip.MustParseAddrPort("10.2.0.2:443"),
	}
	t.Cleanup(func() { removeTestPacketSniffer(DefaultPacketSnifferSessionMgr, key) })

	res1, ready1, err := cp.sniffPkt(key, pkt1)
	if err != nil {
		t.Fatalf("sniffPkt(pkt1): %v", err)
	}
	if ready1 {
		res1.release()
		t.Fatalf("expected NeedMore after first QUIC Initial packet, got result %+v", res1)
	}

	res2, ready2, err := cp.sniffPkt(key, pkt2)
	if err != nil {
		t.Fatalf("sniffPkt(pkt2): %v", err)
	}
	if !ready2 {
		t.Fatal("expected sniffingResult after second QUIC Initial packet")
	}
	defer res2.release()

	if DefaultPacketSnifferSessionMgr.Get(key) != nil {
		t.Fatal("sniffer was not reclaimed immediately upon completion")
	}
	if len(res2.pending) != 1 {
		t.Fatalf("len(pending) = %d, want 1", len(res2.pending))
	}

	// Aggressively reuse and overwrite buffers across all candidate pool
	// classes; if pending aliased the reclaimed sniffer.buf, it will be clobbered.
	for _, sz := range []int{1024, 2048, 4096, 8192} {
		var held [][]byte
		for range 16 {
			b := pool.GetBuffer(sz)
			for i := range b {
				b[i] = 0xCC
			}
			held = append(held, b)
		}
		for _, b := range held {
			pool.PutBuffer(b)
		}
	}

	if !bytes.Equal(res2.pending[0], pkt1) {
		t.Fatal("sniffingResult.pending[0] was corrupted after sniffer reclaim (use-after-free)")
	}
}

// TestPacketSniffer_ExpireDoesNotDeleteReplacement verifies that a delayed
// expire callback for an earlier sniffer leaves a replacement sniffer under the
// same key registered and intact.
func TestPacketSniffer_ExpireDoesNotDeleteReplacement(t *testing.T) {
	mgr := NewPacketSnifferPool()
	key := PacketSnifferKey{
		Src: netip.MustParseAddrPort("10.3.0.1:1234"),
		Dst: netip.MustParseAddrPort("10.3.0.2:443"),
	}
	qs1 := registerTestPacketSniffer(mgr, key, &PacketSnifferOptions{Ttl: time.Hour})
	qs2 := registerTestPacketSniffer(mgr, key, &PacketSnifferOptions{Ttl: time.Hour})
	if qs2 == qs1 {
		t.Fatal("expected a fresh replacement sniffer")
	}
	defer removeTestPacketSniffer(mgr, key)

	// Late timer fire for qs1 must NOT delete qs2.
	mgr.expire(key, qs1)

	if got := mgr.Get(key); got != qs2 {
		t.Fatalf("Get(key) = %p, want replacement sniffer %p", got, qs2)
	}
}
