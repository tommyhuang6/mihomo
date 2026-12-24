package mpquic

import (
	"net"
	"testing"
	"time"
)

func TestHandoverQuota(t *testing.T) {
	var m rotation
	now := time.Unix(1, 0)
	if m.deferMaintenance(now, 5, true, true) || !m.deferMaintenance(now, 6, true, true) {
		t.Fatal("healthy pair should leave two IDs for handover")
	}
	for _, direct := range []bool{false, true} {
		if m.deferMaintenance(now, 6, direct, !direct) || !m.deferMaintenance(now, 7, direct, !direct) {
			t.Fatal("one good path should temporarily reserve one ID")
		}
		if !m.deferMaintenance(now.Add(time.Second), 7, direct, !direct) ||
			!m.deferMaintenance(now.Add(3*time.Second), 8, direct, !direct) ||
			m.deferMaintenance(now.Add(4*time.Second), 7, direct, !direct) {
			t.Fatal("rechecks must not postpone restoring redundancy forever")
		}
		if m.deferMaintenance(now, 8, false, false) {
			t.Fatal("never throttle emergency recovery")
		}
	}
}

func TestHandoverQuotaManualBypass(t *testing.T) {
	m := &rotation{fallback: true, selection: NewPathSelection(1), addrs: make([]*net.UDPAddr, 2),
		policy: func() (int, bool) { return 1, false }}
	for i := range 2 {
		m.selection.Set(i)
		if m.reserveForHandover(nil, i) {
			t.Fatal("manual path must bypass local pressure")
		}
	}
}
