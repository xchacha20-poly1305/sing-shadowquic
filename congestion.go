package shadowquic

import (
	"cmp"
	"context"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	congestion_meta1 "github.com/sagernet/sing-quic/congestion_meta1"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/ntp"
)

type controllerFactory func(congestion.ByteCount) congestion.CongestionControl

func congestionFactory(
	ctx context.Context,
	name string,
	brutal *BrutalOptions,
) (controllerFactory, error) {
	if name == "brutal" {
		return brutalFactory(brutal)
	}
	if brutal != nil {
		return nil, E.New("Brutal options require brutal congestion control")
	}
	switch name {
	case "cubic", "new_reno":
		timeFunc := ntp.TimeFuncFromContext(ctx)
		if timeFunc == nil {
			timeFunc = time.Now
		}
		return func(size congestion.ByteCount) congestion.CongestionControl {
			return congestion_meta1.NewCubicSender(
				congestion_meta1.DefaultClock{TimeFunc: timeFunc},
				size,
				name == "new_reno",
			)
		}, nil
	case "", "bbr":
		return func(size congestion.ByteCount) congestion.CongestionControl {
			return congestion_meta2.NewBbrSenderWithProfile(size, congestion_meta2.ProfileStandard)
		}, nil
	default:
		return nil, E.New("unknown congestion control algorithm: ", name)
	}
}

// Start Brutal with the handshake and let quic-go rebuild it on MTU
// fallback. Keep the existing post-handshake installation for other senders.
func configureShadowCongestion(
	config *quic.Config,
	name string,
	factory controllerFactory,
) controllerFactory {
	if name == "brutal" {
		config.CongestionControlFactory = factory
		return nil
	}
	return factory
}

func (factory controllerFactory) install(conn *quic.Conn) {
	if factory != nil {
		conn.SetCongestionControl(factory(conn.InitialPacketSize()))
	}
}

// SunnyQUIC uses one transport configuration for every noq path, including
// path zero. Only the controller factory is shared, never the controller.
func configureSunnyPaths(
	config *quic.Config,
	cc controllerFactory,
	minimum uint16,
) {
	config.CongestionControlFactory = cc
	config.InitialPacketSize = cmp.Or(config.InitialPacketSize, 1300)
	minimum = cmp.Or(minimum, 1290)
	minimum = max(1200, minimum)
	config.MinPacketSize = minimum
	config.InitialPacketSize = max(minimum, config.InitialPacketSize)
	config.MTUDiscoveryInterval = 90 * time.Second
	config.EnableMTUBlackHoleDetection = true
	// noq declares a black hole after more than three suspicious bursts.
	config.MTUBlackHoleThreshold = 4
}
