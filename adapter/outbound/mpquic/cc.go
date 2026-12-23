package mpquic

import quic "github.com/qoke/mp-quic-go"

// ConfigureCC is an initialization hook for optional congestion controllers.
// Only set it during package initialization, before Config is called. Keep the
// standalone module independent of Mihomo and the optional transport fork.
var ConfigureCC = func(*quic.Config) {}
