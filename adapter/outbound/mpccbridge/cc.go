//go:build with_mpbbr && go1.21

// Package mpccbridge installs Mihomo's BBR sender for the opt-in MPQUIC
// transport. Each path owns its own sampler, pacing budget and RTT source.
package mpccbridge

import (
	"time"

	mp "github.com/metacubex/mihomo/adapter/outbound/mpquic"
	bbr "github.com/metacubex/mihomo/transport/tuic/congestion_v2"
	"github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/quic-go/monotime"
	quic "github.com/qoke/mp-quic-go"
)

func init() {
	mp.ConfigureCC = func(cfg *quic.Config) {
		cfg.MultipathCCFactory = newSender
		// A cheap hedge only for small opening frames on client-initiated
		// streams. The transport copies offsets, never replays app requests.
		dup := quic.NewMultipathDuplicationPolicy()
		dup.SetDuplicateCryptoFrames(false)
		dup.SetDuplicateResets(false)
		dup.SetDuplicatePathCount(2)
		dup.SetDuplicateStreamPrefixes(true)
		dup.Enable()
		cfg.MultipathDuplicationPolicy = dup
	}
}

// BBR only reads RTT measurements. The transport is the sole writer.
type rttView struct{ quic.CCRTTStats }

func (rttView) UpdateRTT(time.Duration, time.Duration) {}
func (rttView) SetMaxAckDelay(time.Duration)           {}
func (rttView) SetInitialRTT(time.Duration)            {}

type sender struct {
	guard  queueGuard
	policy queuePolicy
	id     quic.PathID
	congestion.CongestionControlEx
	rtt   rttView
	mtu   congestion.ByteCount
	acked []congestion.AckedPacketInfo
	lost  []congestion.LostPacketInfo
}

func newSender(id uint64, mtu int64, rtt quic.CCRTTStats) quic.MultipathCC {
	s := &sender{id: quic.PathID(id), rtt: rttView{rtt}, mtu: congestion.ByteCount(mtu)}
	s.reset(32) // Same initial window as Mihomo TUIC and the transport's CUBIC.
	return s
}

func (s *sender) reset(packets congestion.ByteCount) {
	cc := bbr.NewBbrSender(s.mtu, packets, bbr.ProfileStandard)
	cc.SetRTTStatsProvider(s.rtt)
	cc.SetMaxDatagramSize(s.mtu) // Also initialize the pacer's MTU.
	s.CongestionControlEx = cc
	s.guard = queueGuard{}
}

func (s *sender) OnPersistentCongestion() {
	// Discard the stale delivery-rate estimate and restart at two datagrams.
	s.reset(2)
}

func (s *sender) SetMaxDatagramSize(size int64) {
	old := s.mtu
	s.mtu = congestion.ByteCount(size)
	if s.mtu < old {
		// The TUIC sender only supports MTU increases in place.
		s.OnPersistentCongestion()
		return
	}
	s.CongestionControlEx.SetMaxDatagramSize(s.mtu)
}

func (s *sender) TimeUntilSend(inFlight int64) time.Time {
	return s.CongestionControlEx.TimeUntilSend(congestion.ByteCount(inFlight)).ToTime()
}

func (s *sender) HasPacingBudget(now time.Time) bool {
	return s.CongestionControlEx.HasPacingBudget(monotime.FromTime(now))
}

func (s *sender) CanSend(inFlight int64) bool {
	return (s.guard.limit == 0 || inFlight < s.guard.limit) && s.CongestionControlEx.CanSend(congestion.ByteCount(inFlight))
}

func (s *sender) GetCongestionWindow() int64 {
	w := int64(s.CongestionControlEx.GetCongestionWindow())
	if s.guard.limit > 0 {
		return min(w, s.guard.limit)
	}
	return w
}

func (s *sender) OnPacketSent(t time.Time, prior, number, size int64, retransmittable bool) {
	// The transport does not charge ACK-only packets to flight. The TUIC
	// sender otherwise consumes pacing budget even for non-eliciting ACKs,
	// which can delay reverse-direction window updates during a download.
	if !retransmittable {
		return
	}
	if prior == 0 && s.guard.limit > 0 && !t.Before(s.guard.until) {
		s.guard = queueGuard{}
	}
	s.CongestionControlEx.OnPacketSent(monotime.FromTime(t), congestion.ByteCount(prior),
		congestion.PacketNumber(number), congestion.ByteCount(size), retransmittable)
}

func (s *sender) OnCongestionEventEx(prior int64, t time.Time, acked, lost []quic.CCPacket) {
	if len(acked) == 0 && len(lost) == 0 {
		return // TUIC's sampler needs at least one packet number for cleanup.
	}
	s.guard.observe(t, prior, int64(s.mtu), s.rtt, acked, s.policy, s.id)
	at := monotime.FromTime(t)
	// The transport serializes path callbacks. Reuse these slices across ACKs.
	s.acked, s.lost = s.acked[:0], s.lost[:0]
	for _, p := range acked {
		s.acked = append(s.acked, congestion.AckedPacketInfo{
			PacketNumber: congestion.PacketNumber(p.Number),
			BytesAcked:   congestion.ByteCount(p.Bytes),
			ReceivedTime: at,
		})
	}
	for _, p := range lost {
		s.lost = append(s.lost, congestion.LostPacketInfo{
			PacketNumber: congestion.PacketNumber(p.Number),
			BytesLost:    congestion.ByteCount(p.Bytes),
		})
	}
	s.CongestionControlEx.OnCongestionEventEx(congestion.ByteCount(prior), at, s.acked, s.lost)
}
