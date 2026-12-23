package mpquic

import (
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// DeliverySample rates are bytes/s. ACKed QUIC packet bytes include framing
// and may include retransmitted data. Goodput must be counted at the stream
// consumer, not by adding these rates. Confidence is a weight in [0, 1].
type DeliverySample struct {
	DeliveryBps  float64
	BandwidthBps float64
	Confidence   float64
	AppLimited   bool
}

// One per path, protected by scheduler.mu. No per-packet maps or timers.
type deliveryEstimator struct {
	start, lastACK, firstSend, lastSend time.Time
	firstBusy, lastBusy, lastLoaded     time.Time
	bytes                               int64
	delivery, bandwidth, confidence     float64
	limited                             bool
}

func (d *deliveryEstimator) sent(e quic.PathEvent) {
	if !e.AckEliciting || e.IsPathProbe || e.IsPathMTUProbe || e.IsDuplicate || e.CongestionWindow <= 0 {
		return
	}
	// qoke v0.3.1 emits the send callback before adding the packet to
	// bytes in flight. A lone burst isn't evidence of sustained demand.
	if (e.BytesInFlight+e.PacketSize)*4 >= e.CongestionWindow*3 {
		if d.firstBusy.IsZero() || e.SentAt.Sub(d.lastBusy) > staleDelivery {
			d.firstBusy = e.SentAt
		}
		d.lastBusy = e.SentAt
	}
}

const staleDelivery = 3 * time.Second

func (d *deliveryEstimator) acked(e quic.PathEvent) {
	if !e.AckEliciting || e.IsPathProbe || e.IsPathMTUProbe || e.IsDuplicate || e.PacketSize <= 0 {
		return
	}
	now := e.EventAt
	if now.IsZero() || now.Before(d.lastACK) {
		return
	}
	rtt := min(max(e.SmoothedRTT, 50*time.Millisecond), time.Second)
	if d.start.IsZero() || now.Sub(d.lastACK) > staleDelivery {
		d.start, d.firstSend, d.lastSend = now, e.SentAt, e.SentAt
		d.bytes, d.delivery, d.limited = 0, 0, true
		if now.Sub(d.lastBusy) > staleDelivery {
			d.firstBusy, d.lastBusy = time.Time{}, time.Time{}
		}
	}
	d.lastACK = now
	// Finish the *previous* window before counting this packet. All
	// packets from one ACK have the same timestamp and stay together.
	if elapsed := now.Sub(d.start); elapsed >= 2*rtt {
		// ACK compression must not make a batch look faster than it was sent.
		elapsed = max(elapsed, d.lastSend.Sub(d.firstSend))
		d.delivery = float64(d.bytes) / elapsed.Seconds()
		d.limited = d.bytes < 4*1200 || d.lastBusy.Sub(d.firstBusy) < rtt/2
		if !d.limited {
			d.record(now, d.delivery)
		}
		d.start, d.firstSend, d.lastSend = now, e.SentAt, e.SentAt
		d.bytes = 0
		d.firstBusy, d.lastBusy = time.Time{}, time.Time{}
	}
	d.bytes += int64(e.PacketSize)
	if e.SentAt.After(d.lastSend) {
		d.lastSend = e.SentAt
	}
	if e.SentAt.Before(d.firstSend) {
		d.firstSend = e.SentAt
	}
}

// EWMA history, rising faster than it falls. Only loaded windows train it.
// Confidence rises with repeatability, expires even if trickle traffic keeps
// arriving, and never treats an idle sender as a zero-capacity link.
func (d *deliveryEstimator) record(now time.Time, rate float64) {
	conf := d.weight(now)
	if conf == 0 {
		d.bandwidth, d.confidence = rate, 0.25
	} else {
		agreement := min(rate, d.bandwidth) / max(rate, d.bandwidth)
		alpha := 0.20
		if rate > d.bandwidth {
			alpha = 0.50
		}
		d.bandwidth += alpha * (rate - d.bandwidth)
		d.confidence = min(1.0, conf*(0.5+0.5*agreement)+0.25*agreement)
	}
	d.lastLoaded = now
}

func (d *deliveryEstimator) weight(now time.Time) float64 {
	age := max(0, now.Sub(d.lastLoaded)-staleDelivery)
	return d.confidence * max(0.0, 1-age.Seconds()/15)
}

func (d *deliveryEstimator) snapshot(now time.Time) DeliverySample {
	r := DeliverySample{
		DeliveryBps: d.delivery, BandwidthBps: d.bandwidth,
		Confidence: d.weight(now), AppLimited: d.limited,
	}
	if d.lastACK.IsZero() || now.Sub(d.lastACK) > staleDelivery {
		r.DeliveryBps, r.AppLimited = 0, true
	}
	return r
}
