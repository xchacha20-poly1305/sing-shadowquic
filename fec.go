package shadowquic

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"time"

	"github.com/sagernet/quic-go"
	E "github.com/sagernet/sing/common/exceptions"
)

// FECOptions configures each direction from the local endpoint's perspective.
// A nil direction is disabled. An empty direction negotiates the defaults.
type FECOptions struct {
	TX, RX *FECDirectionOptions
}

// FECDirectionOptions mirrors ShadowQUIC's directional FEC configuration.
// Specify N and K together, or Redundancy (repair fraction) with optional N.
// Initial bypasses negotiation and requires matching peer dimensions.
type FECDirectionOptions struct {
	Enable  *bool
	Initial bool
	// Adaptive permits the sender to reduce the configured maximum redundancy.
	Adaptive     bool
	N, K         *uint8
	Redundancy   *float64
	FlushTimeout *time.Duration
}
type fecDirection struct {
	params                     quic.ShadowQUICFECParameters
	initial, fixed, timeoutSet bool
}

type fecSettings struct {
	tx, rx fecDirection
}

func resolveDirection(d *FECDirectionOptions) (fecDirection, error) {
	var result fecDirection
	if d == nil {
		return result, nil
	}
	enabled := d.Enable == nil || *d.Enable
	n, k := uint8(255), uint8(233)
	if d.N != nil {
		n = *d.N
	}
	timeout := 10 * time.Millisecond
	if d.FlushTimeout != nil {
		timeout = *d.FlushTimeout
		if timeout < 0 || timeout%time.Millisecond != 0 || timeout/time.Millisecond > math.MaxUint32 {
			return result, E.New("invalid FEC flush timeout")
		}
	}
	switch {
	case d.Redundancy != nil:
		r := *d.Redundancy
		if d.K != nil || !(r >= 0 && r < 1) || n == 1 {
			return result, E.New("invalid FEC redundancy or dimensions")
		}
		if enabled && d.Initial && r > 0 && (d.N == nil || n == 0) {
			return result, E.New("initial FEC requires explicit N")
		}
		if r == 0 || n == 0 {
			return result, nil
		}
		k = uint8(max(1, min(int(n)-1, int(math.Round(float64(n)*(1-r))))))
	case d.N == nil && d.K == nil:
		if enabled && d.Initial {
			return result, E.New("initial FEC requires explicit dimensions")
		}
	case n == 0 && (d.K == nil || *d.K == 0):
		if enabled && d.Initial {
			return result, E.New("invalid initial FEC dimensions")
		}
		return result, nil
	default:
		if d.N == nil || d.K == nil || *d.K == 0 || *d.K >= n {
			return result, E.New("FEC requires 1 <= K < N <= 255")
		}
		k = *d.K
	}
	if enabled {
		result = fecDirection{
			params: quic.ShadowQUICFECParameters{
				N:            n,
				K:            k,
				Adaptive:     d.Adaptive,
				FlushTimeout: timeout,
			},
			initial:    d.Initial,
			fixed:      d.N != nil || d.Redundancy != nil,
			timeoutSet: d.FlushTimeout != nil,
		}
	}
	return result, nil
}

func configureFEC(cfg *quic.Config, options *FECOptions, client bool) (*fecSettings, error) {
	// Even a disabled ShadowQUIC endpoint must tolerate early private frames.
	initial := new(quic.ShadowQUICFECConfig)
	cfg.ShadowQUICFEC = initial
	if options == nil {
		return nil, nil
	}
	tx, err := resolveDirection(options.TX)
	if err != nil {
		return nil, err
	}
	rx, err := resolveDirection(options.RX)
	if err != nil {
		return nil, err
	}
	if tx.initial {
		initial.TX = tx.params
	}
	// The response itself may already be protected by the server.
	if rx.initial || client {
		initial.RX = rx.params
	}
	return &fecSettings{tx, rx}, nil
}

const (
	connOpcode = 1
	fecOpcode  = 3
)

func appendFEC(b []byte, p quic.ShadowQUICFECConfig) []byte {
	b = binary.BigEndian.AppendUint32(b, 15)
	b = append(b, 1)
	for _, d := range []quic.ShadowQUICFECParameters{p.TX, p.RX} {
		var adaptive byte
		if d.Adaptive {
			adaptive = 1
		}
		b = append(b, d.N, d.K, adaptive)
		b = binary.BigEndian.AppendUint32(b, uint32(d.FlushTimeout/time.Millisecond))
	}
	return b
}

func readFEC(r io.Reader) (quic.ShadowQUICFECConfig, error) {
	var config quic.ShadowQUICFECConfig
	var buffer [19]byte
	if _, err := io.ReadFull(r, buffer[:4]); err != nil {
		return config, err
	}
	length := binary.BigEndian.Uint32(buffer[:4])
	if length < 15 || length > 4096 {
		return config, E.New("invalid FEC parameter length")
	}
	if _, err := io.ReadFull(r, buffer[4:]); err != nil {
		return config, err
	}
	if buffer[4] != 1 {
		return config, E.New("invalid FEC extension")
	}
	for i, parameters := range []*quic.ShadowQUICFECParameters{&config.TX, &config.RX} {
		data := buffer[5+i*7:]
		if data[0] == 0 {
			continue
		}
		parameters.Adaptive = data[2] != 0
		parameters.N, parameters.K = data[0], data[1]
		if parameters.K == 0 || parameters.K >= parameters.N {
			return config, E.New("invalid peer FEC dimensions")
		}
		parameters.FlushTimeout = time.Duration(binary.BigEndian.Uint32(data[3:])) * time.Millisecond
	}
	_, err := io.CopyN(io.Discard, r, int64(length-15))
	return config, err
}

func sameDimensions(a, b quic.ShadowQUICFECParameters) bool {
	return a.N == b.N && a.K == b.K
}

func (f *fecSettings) negotiate(ctx context.Context, c *quic.Conn) error {
	if f == nil || (f.tx.initial || f.tx.params.N == 0) && (f.rx.initial || f.rx.params.N == 0) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stream, err := c.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	defer stream.CancelRead(0)
	defer stream.Close()
	deadline, _ := ctx.Deadline()
	_ = stream.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
	})
	defer stop()
	request := binary.BigEndian.AppendUint64([]byte{CmdExtension}, fecOpcode)
	params := quic.ShadowQUICFECConfig{
		TX: f.tx.params,
		RX: f.rx.params,
	}
	if _, err = stream.Write(appendFEC(append(request, 0), params)); err != nil {
		return err
	}
	var status [1]byte
	if _, err = io.ReadFull(stream, status[:]); err != nil {
		if errors.Is(err, io.EOF) && c.Context().Err() == nil {
			return nil
		}
		return err
	}
	if status[0] == 1 {
		return nil
	}
	if status[0] != 0 {
		return E.New("invalid FEC response")
	}
	ack, err := readFEC(stream)
	if err != nil {
		return err
	}
	if ack.TX.Adaptive && !params.TX.Adaptive || ack.RX.Adaptive && !params.RX.Adaptive ||
		(ack.RX.N != 0 && !sameDimensions(ack.RX, params.RX)) ||
		(f.tx.initial && !sameDimensions(ack.TX, params.TX)) ||
		(params.TX.N == 0 && ack.TX.N != 0) {
		return E.New("conflicting FEC parameters")
	}
	if f.tx.initial || ack.TX.N == 0 {
		return nil
	}
	if err := c.EnableShadowQUICFEC(quic.ShadowQUICFECConfig{TX: ack.TX}); err != nil {
		return err
	}
	startAdaptiveFEC(c, ack.TX)
	return nil
}

func (d fecDirection) accept(request quic.ShadowQUICFECParameters, transmit bool) quic.ShadowQUICFECParameters {
	if request.N == 0 || d.params.N == 0 {
		return quic.ShadowQUICFECParameters{}
	}
	request.Adaptive = request.Adaptive && d.params.Adaptive
	if d.fixed {
		if transmit && !sameDimensions(request, d.params) {
			return quic.ShadowQUICFECParameters{}
		}
		request.N, request.K = d.params.N, d.params.K
	}
	if d.timeoutSet || d.initial {
		request.FlushTimeout = d.params.FlushTimeout
	}
	return request
}

func (s *serverSession) handleExtension(stream *quic.Stream, r io.Reader) {
	defer stream.Close()
	defer stream.CancelRead(0)
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	var header [9]byte
	if _, err := io.ReadFull(r, header[:]); err != nil || s.requireSunnyAuth {
		return
	}
	opcode := binary.BigEndian.Uint64(header[:8])
	if opcode == connOpcode && header[8] == 0 {
		stats := s.quicConn.ConnectionStats()
		response := binary.BigEndian.AppendUint32([]byte{0}, 26)
		response = binary.BigEndian.AppendUint64(response, stats.PacketsLost)
		response = binary.BigEndian.AppendUint64(response, stats.PacketsSent)
		response = binary.BigEndian.AppendUint64(response, math.Float64bits(float64(stats.SmoothedRTT)/float64(time.Millisecond)))
		response = binary.BigEndian.AppendUint16(response, stats.CurrentMTU)
		_, _ = stream.Write(response)
		return
	}
	if opcode != fecOpcode {
		return
	}
	if header[8] == 1 {
		stats := s.quicConn.ShadowQUICFECStats()
		response := binary.BigEndian.AppendUint32([]byte{0}, 40)
		for _, count := range [...]uint64{stats.SourcesRX, stats.Recovered, stats.RepairsRX, stats.SourcesTX, stats.RepairsTX} {
			response = binary.BigEndian.AppendUint64(response, count)
		}
		_, _ = stream.Write(response)
		return
	}
	if header[8] != 0 {
		return
	}
	req, err := readFEC(r)
	if err != nil || !s.fecClaimed.CompareAndSwap(false, true) {
		_, _ = stream.Write([]byte{1, 0})
		return
	}
	select {
	case <-s.quicConn.HandshakeComplete():
	case <-s.quicConn.Context().Done():
		return
	}
	var resp quic.ShadowQUICFECConfig
	if fec := s.fec; fec != nil {
		// Both messages are from the client's perspective.
		if fec.tx.initial && req.RX.N != 0 && !sameDimensions(req.RX, fec.tx.params) {
			_, _ = stream.Write([]byte{1, 0})
			return
		}
		resp.TX = fec.rx.accept(req.TX, false)
		resp.RX = fec.tx.accept(req.RX, true)
		cfg := quic.ShadowQUICFECConfig{TX: resp.RX, RX: resp.TX}
		// Initial directions are already running with local settings.
		if fec.tx.initial {
			cfg.TX = quic.ShadowQUICFECParameters{}
		}
		if fec.rx.initial {
			cfg.RX = quic.ShadowQUICFECParameters{}
		}
		if err := s.quicConn.EnableShadowQUICFEC(cfg); err != nil {
			_, _ = stream.Write([]byte{1, 0})
			return
		}
		startAdaptiveFEC(s.quicConn, cfg.TX)
	}
	_, _ = stream.Write(appendFEC([]byte{0}, resp))
}

// Sample only the local transmit path. Small windows accumulate until the
// estimate covers at least 50 packets. Late ACKs can decrease PacketsLost.
func startAdaptiveFEC(c *quic.Conn, tx quic.ShadowQUICFECParameters) {
	limit := tx.N - tx.K
	if !tx.Adaptive || limit <= 1 {
		return
	}
	base := c.ConnectionStats()
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		var loss float32
		repairs := limit
		for {
			select {
			case <-c.Context().Done():
				return
			case <-ticker.C:
			}
			current := c.ConnectionStats()
			if current.PacketsSent < base.PacketsSent || current.PacketsLost < base.PacketsLost {
				base = current
				continue
			}
			sent := current.PacketsSent - base.PacketsSent
			if sent < 50 {
				continue
			}
			sample := float32(current.PacketsLost-base.PacketsLost) / float32(sent)
			base = current
			alpha := float32(0.05)
			if sample > loss {
				alpha = 0.2
			}
			loss += alpha * (sample - loss)
			target := math.Ceil(float64(1.1 * loss * float32(tx.N)))
			next := uint8(max(1, min(target, float64(limit))))
			if next != repairs {
				if err := c.SetShadowQUICFECRepairs(next); err != nil {
					return
				}
				repairs = next
			}
		}
	}()
}
