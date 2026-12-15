package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/Diniboy1123/usque/internal"
	"github.com/songgao/water"
	"golang.zx2c4.com/wireguard/tun"
)

// NetBuffer is a pool of byte slices with a fixed capacity.
// Helps to reduce memory allocations and improve performance.
// It uses a sync.Pool to manage the byte slices.
// The capacity of the byte slices is set when the pool is created.
type NetBuffer struct {
	capacity int
	buf      sync.Pool
}

// Get returns a byte slice from the pool.
func (n *NetBuffer) Get() []byte {
	return *(n.buf.Get().(*[]byte))
}

// Put places a byte slice back into the pool.
// It checks if the capacity of the byte slice matches the pool's capacity.
// If it doesn't match, the byte slice is not returned to the pool.
func (n *NetBuffer) Put(buf []byte) {
	if cap(buf) != n.capacity {
		return
	}
	n.buf.Put(&buf)
}

// NewNetBuffer creates a new NetBuffer with the specified capacity.
// The capacity must be greater than 0.
func NewNetBuffer(capacity int) *NetBuffer {
	if capacity <= 0 {
		panic("capacity must be greater than 0")
	}
	return &NetBuffer{
		capacity: capacity,
		buf: sync.Pool{
			New: func() interface{} {
				b := make([]byte, capacity)
				return &b
			},
		},
	}
}

// TunnelDevice abstracts a TUN device so that we can use the same tunnel-maintenance code
// regardless of the underlying implementation.
type TunnelDevice interface {
	// ReadPacket reads a packet from the device (using the given mtu) and returns its contents.
	ReadPacket(buf []byte) (int, error)
	// WritePacket writes a packet to the device.
	WritePacket(pkt []byte) error
}

// NetstackAdapter wraps a tun.Device (e.g. from netstack) to satisfy TunnelDevice.
type NetstackAdapter struct {
	dev             tun.Device
	tunnelBufPool   sync.Pool
	tunnelSizesPool sync.Pool
}

func (n *NetstackAdapter) ReadPacket(buf []byte) (int, error) {
	packetBufsPtr := n.tunnelBufPool.Get().(*[][]byte)
	sizesPtr := n.tunnelSizesPool.Get().(*[]int)

	defer func() {
		(*packetBufsPtr)[0] = nil
		n.tunnelBufPool.Put(packetBufsPtr)
		n.tunnelSizesPool.Put(sizesPtr)
	}()

	(*packetBufsPtr)[0] = buf
	(*sizesPtr)[0] = 0

	_, err := n.dev.Read(*packetBufsPtr, *sizesPtr, 0)
	if err != nil {
		return 0, err
	}

	return (*sizesPtr)[0], nil
}

func (n *NetstackAdapter) WritePacket(pkt []byte) (err error) {
	packetBufsPtr := n.tunnelBufPool.Get().(*[][]byte)
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("netstack write closed: %v", r)
		}
		(*packetBufsPtr)[0] = nil
		n.tunnelBufPool.Put(packetBufsPtr)
	}()

	(*packetBufsPtr)[0] = pkt
	_, err = n.dev.Write(*packetBufsPtr, 0)
	return err
}

// NewNetstackAdapter creates a new NetstackAdapter.
func NewNetstackAdapter(dev tun.Device) TunnelDevice {
	return &NetstackAdapter{
		dev: dev,
		tunnelBufPool: sync.Pool{
			New: func() interface{} {
				buf := make([][]byte, 1)
				return &buf
			},
		},
		tunnelSizesPool: sync.Pool{
			New: func() interface{} {
				sizes := make([]int, 1)
				return &sizes
			},
		},
	}
}

// WaterAdapter wraps a *water.Interface so it satisfies TunnelDevice.
type WaterAdapter struct {
	iface *water.Interface
}

func (w *WaterAdapter) ReadPacket(buf []byte) (int, error) {
	n, err := w.iface.Read(buf)
	if err != nil {
		return 0, err
	}

	return n, nil
}

func (w *WaterAdapter) WritePacket(pkt []byte) error {
	_, err := w.iface.Write(pkt)
	return err
}

// NewWaterAdapter creates a new WaterAdapter.
func NewWaterAdapter(iface *water.Interface) TunnelDevice {
	return &WaterAdapter{iface: iface}
}

// CONNECT-IP context ID 0 is encoded as a one-byte QUIC varint. Reserving this
// byte before packets lets connect-ip-go send outbound datagrams in place.
const datagramContextIDHeadroom = 1

// MaintainTunnelConfig contains runtime settings for tunnel maintenance.
type MaintainTunnelConfig struct {
	TLSConfig         *tls.Config
	KeepalivePeriod   time.Duration
	InitialPacketSize uint16
	Endpoint          net.Addr
	Device            TunnelDevice
	MTU               int
	ReconnectDelay    time.Duration
	AlwaysReconnect   bool
	UseHTTP2          bool
	DialContext       DialContextFunc
	OnReady           func()
	OnUnavailable     func()
	// OnConnectError, when set, is invoked on each failed establishment attempt.
	// Returning true stops reconnecting immediately instead of sleeping/retrying.
	OnConnectError func(error) bool
	// A zero establishment timeout leaves the attempt governed by ctx.
	EstablishTimeout time.Duration
	// CloseDevice, when set, transfers device ownership to the supervisor.
	// It must unblock ReadPacket so that the single reader can be joined.
	CloseDevice func()
	// OnConnect is a path to an executable run after every successful tunnel
	// connect. It is exec'd directly (no shell, no args) and runs fire-and-forget.
	OnConnect string
	// OnDisconnect is a path to an executable run after every tunnel loss.
	// It is exec'd directly (no shell, no args) and runs fire-and-forget.
	OnDisconnect string
	// HookEnv is a set of USQUE_* environment variables layered on top of the
	// parent process env for OnConnect / OnDisconnect invocations. USQUE_EVENT
	// and USQUE_ENDPOINT are set by MaintainTunnel itself.
	HookEnv map[string]string
}

// cloneHookEnv returns a shallow copy of src so concurrent hook invocations
// do not share a map.
func cloneHookEnv(src map[string]string) map[string]string {
	out := make(map[string]string, len(src)+2)
	for k, v := range src {
		out[k] = v
	}
	return out
}

// sleepCtx sleeps for d or until ctx is cancelled, whichever comes first.
// Returns ctx.Err() on cancellation and nil on normal completion.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type outboundPacket struct {
	buf []byte
	n   int
}

// One reader owns the device across all generations. Dropping excess packets
// keeps the netstack's synchronous write notifications from blocking on reconnect.
func readDevice(ctx context.Context, dev TunnelDevice, pool *NetBuffer, out chan<- outboundPacket) {
	defer close(out)
	for {
		buf := pool.Get()
		n, err := dev.ReadPacket(buf[datagramContextIDHeadroom:])
		if err != nil || ctx.Err() != nil {
			pool.Put(buf)
			return
		}
		select {
		case out <- outboundPacket{buf, n}:
		default:
			pool.Put(buf)
		}
	}
}

// The watchdog covers establishment only. The HTTP/2 request remains alive
// until the generation ends, even if the initial budget has long expired.
func attemptContext(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc, func() bool) {
	ctx, cancel := context.WithCancel(parent)
	if timeout <= 0 {
		return ctx, cancel, func() bool { return ctx.Err() == nil }
	}
	timer := time.AfterFunc(timeout, cancel)
	return ctx, cancel, func() bool { return timer.Stop() && ctx.Err() == nil }
}

func retryDelay(base time.Duration, failures int) time.Duration {
	if base <= 0 {
		return 0
	}
	delay := min(base<<min(failures, 6), 15*time.Second)
	return delay - time.Duration(rand.Float64()*float64(delay)/4)
}

// MaintainTunnel reconnects the network pumps while retaining a single TUN reader.
func MaintainTunnel(ctx context.Context, cfg MaintainTunnelConfig) {
	errDeviceClosed := errors.New("tunnel device closed")
	if cfg.UseHTTP2 {
		if _, ok := cfg.Endpoint.(*net.TCPAddr); !ok {
			log.Fatalf("MaintainTunnel: HTTP/2 mode requires a *net.TCPAddr endpoint, got %T", cfg.Endpoint)
		}
	} else {
		if _, ok := cfg.Endpoint.(*net.UDPAddr); !ok {
			log.Fatalf("MaintainTunnel: HTTP/3 mode requires a *net.UDPAddr endpoint, got %T", cfg.Endpoint)
		}
	}

	packetBufferPool := NewNetBuffer(cfg.MTU + datagramContextIDHeadroom)
	packets := make(chan outboundPacket, 32)
	readerCtx := ctx
	if cfg.CloseDevice != nil {
		// Keep consuming netstack notifications until CloseDevice has stopped its writers.
		readerCtx = context.WithoutCancel(ctx)
	}
	go readDevice(readerCtx, cfg.Device, packetBufferPool, packets)
	if cfg.CloseDevice != nil {
		defer func() {
			cfg.CloseDevice()
			for packet := range packets {
				packetBufferPool.Put(packet.buf)
			}
		}()
	}
	failures := 0

	for {
		if ctx.Err() != nil {
			return
		}

		if !cfg.AlwaysReconnect {
			log.Println("Tunnel idle. Waiting for outbound activity before reconnecting...")
			select {
			case packet, ok := <-packets:
				if !ok {
					return
				}
				packetBufferPool.Put(packet.buf)
			case <-ctx.Done():
				return
			}
		}
		log.Printf("Establishing MASQUE connection to %s", cfg.Endpoint)
		generation, stopGeneration, established := attemptContext(ctx, cfg.EstablishTimeout)
		udpConn, tr, ipConn, rsp, err := ConnectTunnelWithDialer(
			generation,
			cfg.TLSConfig,
			internal.DefaultQuicConfig(cfg.KeepalivePeriod, cfg.InitialPacketSize),
			internal.ConnectURI,
			cfg.Endpoint,
			cfg.UseHTTP2,
			cfg.DialContext,
		)

		if !established() {
			err = context.DeadlineExceeded
		}
		if err == nil && rsp.StatusCode != 200 {
			err = fmt.Errorf("unexpected CONNECT status %s", rsp.Status)
		}
		if err != nil {
			stopGeneration()
			if ipConn != nil {
				_ = ipConn.Close()
			}
			if tr != nil {
				_ = tr.Close()
			}
			if udpConn != nil {
				_ = udpConn.Close()
			}
			if ctx.Err() != nil {
				return
			}
			log.Printf("Failed to connect tunnel: %v", err)
			if cfg.OnConnectError != nil && cfg.OnConnectError(err) {
				return
			}
			if sleepCtx(ctx, retryDelay(cfg.ReconnectDelay, failures)) != nil {
				return
			}
			failures++
			continue
		}
		connectedAt := time.Now()
		log.Println("Connected to MASQUE server")
		if cfg.OnReady != nil {
			cfg.OnReady()
		}

		if cfg.OnConnect != "" {
			env := cloneHookEnv(cfg.HookEnv)
			env["USQUE_EVENT"] = "connect"
			env["USQUE_ENDPOINT"] = cfg.Endpoint.String()
			RunHook(cfg.OnConnect, env)
		}

		errChan := make(chan error, 2)
		pumpCtx, cancelPumps := context.WithCancel(generation)
		var wg sync.WaitGroup

		wg.Add(2)

		go func() {
			defer wg.Done()
			for {
				var packet outboundPacket
				select {
				case <-pumpCtx.Done():
					return
				case packet = <-packets:
				}
				if packet.buf == nil {
					errChan <- errDeviceClosed
					return
				}
				buf, n := packet.buf, packet.n
				icmp, err := ipConn.WritePacketBuffer(buf, datagramContextIDHeadroom, n)
				if err != nil {
					packetBufferPool.Put(buf)
					if cfg.UseHTTP2 || errors.As(err, new(*connectip.CloseError)) {
						errChan <- fmt.Errorf("connection closed while writing to IP connection: %w", err)
						return
					}
					log.Printf("Error writing to IP connection: %v, continuing...", err)
					continue
				}
				packetBufferPool.Put(buf)

				if len(icmp) > 0 {
					if err := cfg.Device.WritePacket(icmp); err != nil {
						if errors.As(err, new(*connectip.CloseError)) {
							errChan <- fmt.Errorf("connection closed while writing ICMP to TUN device: %w", err)
							return
						}
						log.Printf("Error writing ICMP to TUN device: %v, continuing...", err)
					}
				}
			}
		}()

		go func() {
			defer wg.Done()
			for {
				packet, err := ipConn.ReadPacketZeroCopy(true)
				if pumpCtx.Err() != nil {
					return
				}
				if err != nil {
					if cfg.UseHTTP2 {
						errChan <- fmt.Errorf("connection closed while reading from IP connection: %w", err)
						return
					}
					if errors.As(err, new(*connectip.CloseError)) {
						errChan <- fmt.Errorf("connection closed while reading from IP connection: %w", err)
						return
					}
					log.Printf("Error reading from IP connection: %v, continuing...", err)
					continue
				}
				if err := cfg.Device.WritePacket(packet); err != nil {
					errChan <- fmt.Errorf("failed to write to TUN device: %w", err)
					return
				}
			}
		}()

		select {
		case err = <-errChan:
		case <-ctx.Done():
		}
		if cfg.OnUnavailable != nil {
			cfg.OnUnavailable()
		}
		cancelPumps()
		stopGeneration()
		_ = ipConn.Close()
		if ctx.Err() == nil {
			log.Printf("Tunnel connection lost: %v. Reconnecting...", err)
		}

		if cfg.OnDisconnect != "" {
			env := cloneHookEnv(cfg.HookEnv)
			env["USQUE_EVENT"] = "disconnect"
			env["USQUE_ENDPOINT"] = cfg.Endpoint.String()
			RunHook(cfg.OnDisconnect, env)
		}

		wg.Wait()
		if tr != nil {
			_ = tr.Close()
		}
		if udpConn != nil {
			_ = udpConn.Close()
		}
		if ctx.Err() != nil || errors.Is(err, errDeviceClosed) {
			return
		}
		if time.Since(connectedAt) >= 60*time.Second {
			failures = 0
		}
		if sleepCtx(ctx, retryDelay(cfg.ReconnectDelay, failures)) != nil {
			return
		}
		failures++
	}
}
