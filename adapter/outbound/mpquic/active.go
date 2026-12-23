package mpquic

import quic "github.com/qoke/mp-quic-go"

// ActiveCandidate reports the usable foreground path of a fallback session:
// zero for direct or a 1-based candidate index. Never report an unvalidated
// preference, nor consult the mutable routes owned by the rotation worker.
func ActiveCandidate(c *quic.Conn) (int, bool) {
	v, ok := rotations.Load(c)
	if !ok || !v.(*rotation).fallback || c.Context().Err() != nil {
		return 0, false
	}
	s, ok := c.MultipathController().(*scheduler)
	if !ok {
		return 0, false
	}
	return s.activeCandidate(c.Paths())
}

func (s *scheduler) activeCandidate(paths []quic.PathInfo) (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *pathMetrics
	var standby bool
	for _, path := range paths {
		p := s.paths[path.ID]
		if path.State != quic.PathStateActive || p == nil || p.lastRX == nil || p.failed {
			continue
		}
		// Match QUIC backup filtering in both directions. During promotion
		// two paths may briefly have the same role; prefer the latest send
		// excluding pure ACKs and path probes (see OnPacketSent).
		backup := path.Status == quic.PathStatusBackup || path.PeerStatus == quic.PathStatusBackup
		if best == nil || (standby && !backup) || (standby == backup && p.LastPacketTime.After(best.LastPacketTime)) {
			best, standby = p, backup
		}
	}
	if best == nil {
		return 0, false
	}
	return best.route, true
}
