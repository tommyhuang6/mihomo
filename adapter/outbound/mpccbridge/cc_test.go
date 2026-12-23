//go:build with_mpbbr

package mpccbridge

import (
	"testing"
	"time"

	mp "github.com/metacubex/mihomo/adapter/outbound/mpquic"
	quic "github.com/qoke/mp-quic-go"
)

type testRTT time.Duration

func (r testRTT) MinRTT() time.Duration        { return time.Duration(r) }
func (r testRTT) SmoothedRTT() time.Duration   { return time.Duration(r) }
func (r testRTT) LatestRTT() time.Duration     { return time.Duration(r) }
func (r testRTT) MeanDeviation() time.Duration { return 0 }
func (r testRTT) MaxAckDelay() time.Duration   { return 0 }
func (r testRTT) PTO(bool) time.Duration       { return time.Duration(r) }

func TestIndependentPathPacingAndACKs(t *testing.T) {
	factory := mp.Config().MultipathCCFactory
	if factory == nil {
		t.Fatal("BBR not registered")
	}
	const mtu = 1200
	primary := factory(0, mtu, testRTT(50*time.Millisecond))
	relay := factory(1, mtu, testRTT(500*time.Millisecond))
	start := time.Now()
	window := primary.GetCongestionWindow()
	var acked []quic.CCPacket
	var prior int64
	for primary.HasPacingBudget(start) && primary.CanSend(prior) {
		pn := int64(len(acked))
		primary.OnPacketSent(start, prior, pn, mtu, true)
		acked = append(acked, quic.CCPacket{Number: pn, Bytes: mtu})
		prior += mtu
	}
	next := primary.TimeUntilSend(prior)
	if prior == 0 || !next.After(start) || !primary.HasPacingBudget(next) {
		t.Fatalf("invalid pacing deadline: sent=%d delay=%v", prior, next.Sub(start))
	}
	if !relay.TimeUntilSend(0).IsZero() || !relay.HasPacingBudget(start) {
		t.Fatal("sending on path 0 depleted path 1's pacing budget")
	}
	primary.OnCongestionEventEx(prior, start.Add(50*time.Millisecond), acked, nil)
	if primary.GetCongestionWindow() <= window || relay.GetCongestionWindow() != window {
		t.Fatal("ACKs should grow only the acknowledged path's startup window")
	}
}

func TestLossAndWindowReset(t *testing.T) {
	s := newSender(2, 1200, testRTT(100*time.Millisecond))
	start := time.Now()
	s.OnCongestionEventEx(0, start, nil, nil)
	s.OnPacketSent(start, 0, 1, 1200, true)
	s.OnCongestionEventEx(1200, start.Add(time.Second), nil, []quic.CCPacket{{Number: 1, Bytes: 1200}})
	s.SetMaxDatagramSize(1350)
	s.OnPersistentCongestion()
	if !s.InSlowStart() || s.GetCongestionWindow() != 2*1350 || s.CanSend(2*1350) {
		t.Fatal("persistent congestion must restart at two datagrams")
	}
	s.SetMaxDatagramSize(1200)
	if s.GetCongestionWindow() != 2*1200 {
		t.Fatal("MTU reduction did not reset the sender")
	}
}

func TestACKsDoNotConsumeDataPacing(t *testing.T) {
	const mtu = 1200
	s := newSender(0, mtu, testRTT(80*time.Millisecond))
	now := time.Now()
	for i := int64(0); i < 500; i++ {
		s.OnPacketSent(now, 0, i, 80, false)
	}
	if !s.HasPacingBudget(now) || !s.TimeUntilSend(0).IsZero() {
		t.Fatal("pure ACKs exhausted the reverse data budget")
	}
	window := s.GetCongestionWindow()
	s.OnPacketSent(now, 0, 500, mtu, true)
	s.OnCongestionEventEx(mtu, now.Add(80*time.Millisecond), []quic.CCPacket{{Number: 500, Bytes: mtu}}, nil)
	if s.GetCongestionWindow() <= window {
		t.Fatal("data after ACK-only packet number gap not acknowledged")
	}
}
