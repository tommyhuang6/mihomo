package mpquic

import (
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

func TestDeliveryEstimator(t *testing.T) {
	var d deliveryEstimator
	now := time.Unix(100, 0)
	for i := 0; i <= 40; i++ {
		e := quic.PathEvent{
			AckEliciting: true, PacketSize: 1200, CongestionWindow: 12000, BytesInFlight: 9600,
			SentAt: now.Add(-50 * time.Millisecond), EventAt: now, SmoothedRTT: 50 * time.Millisecond,
		}
		d.sent(e)
		d.acked(e)
		now = now.Add(10 * time.Millisecond)
	}
	r := d.snapshot(now)
	if r.AppLimited || r.BandwidthBps != 120000 || r.DeliveryBps != 120000 || r.Confidence < .9 {
		t.Fatalf("saturated estimate: %+v", r)
	}
	for i := 0; i < 10; i++ {
		e := quic.PathEvent{AckEliciting: true, PacketSize: 100, CongestionWindow: 12000, EventAt: now, SentAt: now.Add(-50 * time.Millisecond)}
		d.sent(e)
		d.acked(e)
		now = now.Add(50 * time.Millisecond)
	}
	small := d.snapshot(now)
	if !small.AppLimited || small.DeliveryBps >= 3000 || small.BandwidthBps != r.BandwidthBps {
		t.Fatalf("application-limited window trained the capacity estimate: %+v", small)
	}
	idle := d.snapshot(now.Add(10 * time.Second))
	if idle.DeliveryBps != 0 || idle.Confidence >= small.Confidence || idle.Confidence <= 0 {
		t.Fatalf("stale estimate: %+v", idle)
	}
	if d.snapshot(now.Add(time.Minute)).Confidence != 0 {
		t.Fatal("idle estimate still trusted")
	}
}

func TestDeliveryACKCompression(t *testing.T) {
	var d deliveryEstimator
	now := time.Unix(100, 0)
	for i := 0; i < 11; i++ {
		e := quic.PathEvent{
			AckEliciting: true, PacketSize: 1200, CongestionWindow: 4800, BytesInFlight: 3600,
			EventAt: now, SentAt: now.Add(time.Duration(i-11) * 20 * time.Millisecond),
		}
		d.sent(e)
		d.acked(e)
	}
	for _, e := range []quic.PathEvent{
		{PacketSize: 1200},
		{AckEliciting: true, PacketSize: 1200, IsPathProbe: true},
		{AckEliciting: true, PacketSize: 1200, IsPathMTUProbe: true},
		{AckEliciting: true, PacketSize: 1200, IsDuplicate: true},
	} {
		e.SentAt, e.EventAt = now, now.Add(time.Millisecond)
		d.sent(e)
		d.acked(e)
	}
	now = now.Add(100 * time.Millisecond)
	d.acked(quic.PathEvent{AckEliciting: true, PacketSize: 1200, EventAt: now, SentAt: now})
	if got := d.snapshot(now); got.DeliveryBps != 66000 || got.BandwidthBps != 66000 {
		t.Fatalf("rate must use 200ms send span, not 100ms ACK span: %+v", got)
	}
}
