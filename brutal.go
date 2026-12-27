package shadowquic

import (
	"cmp"
	"math"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	E "github.com/sagernet/sing/common/exceptions"
)

// BrutalOptions configures the local sender. Zero values select ShadowQUIC's
// defaults. Bandwidth is a bit/s hint for the window, not a rate limit.
type BrutalOptions struct {
	Bandwidth      uint64
	MinWindow      uint64 // bytes
	CWNDGain       float64
	MinACKRate     float64
	MinSampleCount uint64
	ACKCompensate  bool
}

func brutalFactory(options *BrutalOptions) (controllerFactory, error) {
	var cfg BrutalOptions
	if options != nil {
		cfg = *options
	}
	cfg.Bandwidth = cmp.Or(cfg.Bandwidth, 10_000_000)
	cfg.MinWindow = cmp.Or(cfg.MinWindow, 16*1024)
	cfg.CWNDGain = cmp.Or(cfg.CWNDGain, 1.10)
	cfg.MinACKRate = cmp.Or(cfg.MinACKRate, 0.8)
	cfg.MinSampleCount = cmp.Or(cfg.MinSampleCount, 50)
	if cfg.MinWindow > math.MaxInt64 {
		return nil, E.New("Brutal minimum window exceeds int64")
	}
	if !(cfg.CWNDGain > 0 && cfg.CWNDGain <= math.MaxFloat64) {
		return nil, E.New("invalid Brutal window gain")
	}
	if !(cfg.MinACKRate > 0 && cfg.MinACKRate <= 1) {
		return nil, E.New("invalid Brutal minimum ACK rate")
	}
	return func(mtu congestion.ByteCount) congestion.CongestionControl {
		c := &brutalSender{
			cfg:     cfg,
			start:   monotime.Now(),
			mtu:     mtu,
			ackRate: 1,
		}
		c.refreshWindow()
		c.tokens = c.capacity
		c.lastRefill = c.start
		return c
	}, nil
}

var _ congestion.CongestionControlEx = (*brutalSender)(nil)

type brutalSlot struct {
	second      int64
	acked, lost uint64
}

// Each path has its own brutal-core 0.1.0 estimator and transport pacer.
type brutalSender struct {
	cfg                  BrutalOptions
	start                monotime.Time
	stats                congestion.RTTStatsProvider
	srtt                 time.Duration
	slots                [5]brutalSlot
	pendingLoss          uint64
	ackRate              float64
	mtu, window          congestion.ByteCount
	capacity, tokens     congestion.ByteCount
	lastRefill, nextSend monotime.Time
}

func (c *brutalSender) SetRTTStatsProvider(stats congestion.RTTStatsProvider) {
	c.stats = stats
}

func (c *brutalSender) SetMaxDatagramSize(size congestion.ByteCount) {
	c.mtu = size
	c.refreshWindow()
}

func (c *brutalSender) refreshWindow() {
	rtt := cmp.Or(c.srtt, 100*time.Millisecond)
	rate := 1.0
	if c.cfg.ACKCompensate {
		rate = max(c.ackRate, c.cfg.MinACKRate)
	}
	window := float64(c.cfg.Bandwidth) * rtt.Seconds() * c.cfg.CWNDGain / rate / 8
	c.window = math.MaxInt64
	if window < math.MaxInt64 {
		c.window = max(congestion.ByteCount(window), congestion.ByteCount(c.cfg.MinWindow), c.mtu)
	}
	// Quinn and noq pace a window over the transport RTT. Target 2ms
	// bursts, bounded by 10ms of data and at least one datagram.
	if c.window <= math.MaxUint32 {
		perMS := float64(c.window) * float64(time.Millisecond) / float64(c.transportRTT())
		target := min(max(congestion.ByteCount(2*perMS), 10*c.mtu), 256*c.mtu)
		c.capacity = min(target, max(c.mtu, congestion.ByteCount(10*perMS)))
		c.tokens = min(c.tokens, c.capacity)
	}
}

func (c *brutalSender) transportRTT() time.Duration {
	if c.stats != nil && c.stats.SmoothedRTT() > 0 {
		return c.stats.SmoothedRTT()
	}
	return 100 * time.Millisecond
}

// quic-go also calls the individual callbacks. Consume only the batch to
// count each packet once and refresh the window at the end of the ACK.
func (c *brutalSender) OnCongestionEventEx(
	_ congestion.ByteCount,
	now monotime.Time,
	acked []congestion.AckedPacketInfo,
	lost []congestion.LostPacketInfo,
) {
	// Quinn and noq end the ACK batch before detecting losses. They
	// report total lost bytes once per event, including timer-only events.
	// Carry these estimates into the next ACK batch.
	var lostBytes congestion.ByteCount
	for _, packet := range lost {
		lostBytes += packet.BytesLost
	}
	losses := c.pendingLoss
	c.pendingLoss = uint64((lostBytes + c.mtu - 1) / c.mtu)
	if len(acked) == 0 {
		c.pendingLoss += losses
		return
	}
	second := int64(max(now.Sub(c.start), 0) / time.Second)
	slot := &c.slots[second%int64(len(c.slots))]
	if slot.second != second {
		*slot = brutalSlot{second: second}
	}
	sample := c.transportRTT()
	for _, packet := range acked {
		slot.acked += uint64((packet.BytesAcked + c.mtu - 1) / c.mtu)
		if c.srtt == 0 {
			c.srtt = sample
		} else {
			c.srtt = time.Duration(0.875*float64(c.srtt) + 0.125*float64(sample))
		}
	}
	slot.lost += losses
	var totalACKed, totalLost uint64
	for _, s := range c.slots {
		if second-s.second < int64(len(c.slots)) {
			totalACKed += s.acked
			totalLost += s.lost
		}
	}
	c.ackRate = 1
	if totalACKed+totalLost >= c.cfg.MinSampleCount {
		c.ackRate = float64(totalACKed) / float64(totalACKed+totalLost)
	}
	c.refreshWindow()
}

func (c *brutalSender) HasPacingBudget(now monotime.Time) bool {
	c.nextSend = 0
	if c.tokens >= c.mtu || c.window > math.MaxUint32 {
		return true
	}
	rate := 1.25 * float64(c.window) / float64(c.transportRTT())
	refill := math.Round(float64(max(now.Sub(c.lastRefill), 0)) * rate)
	if refill > 0 {
		c.tokens += congestion.ByteCount(min(refill, float64(c.capacity-c.tokens)))
		c.lastRefill = now
	}
	if c.tokens >= c.mtu {
		return true
	}
	c.nextSend = now.Add(max(time.Nanosecond, time.Duration(float64(c.capacity-c.tokens)/rate)))
	return false
}

func (c *brutalSender) OnPacketSent(
	_ monotime.Time,
	_ congestion.ByteCount,
	_ congestion.PacketNumber,
	size congestion.ByteCount,
	_ bool,
) {
	c.tokens = max(0, c.tokens-size)
}

func (c *brutalSender) TimeUntilSend(congestion.ByteCount) monotime.Time {
	return c.nextSend
}

func (c *brutalSender) GetCongestionWindow() congestion.ByteCount {
	return c.window
}

func (c *brutalSender) CanSend(inFlight congestion.ByteCount) bool {
	return inFlight < c.window
}

func (*brutalSender) InSlowStart() bool {
	return false
}

func (*brutalSender) InRecovery() bool {
	return false
}

func (*brutalSender) MaybeExitSlowStart() {
}

func (*brutalSender) OnPacketAcked(
	congestion.PacketNumber,
	congestion.ByteCount,
	congestion.ByteCount,
	monotime.Time,
) {
}

func (*brutalSender) OnCongestionEvent(
	congestion.PacketNumber,
	congestion.ByteCount,
	congestion.ByteCount,
) {
}

func (*brutalSender) OnRetransmissionTimeout(bool) {
}

func (*brutalSender) OnPacketNeutered(congestion.PacketNumber) {
}

func (*brutalSender) OnPacketsLost(congestion.PacketNumber) {
}

func (*brutalSender) OnAppLimited(congestion.ByteCount) {
}
