package hbb

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/nacl/secretbox"
	"google.golang.org/protobuf/proto"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

const (
	Version     = "1.4.1"
	RS_PUB_KEY  = "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw="
	relayPort   = 21117
	punchMaxTry = 3

	// ioregPath is absolute on purpose; see machineUUID.
	ioregPath = "/usr/sbin/ioreg"
)

type LoginKind int

const (
	LoginDefault LoginKind = iota
	LoginFileTransfer
	LoginTunnel
	LoginTerminal
)

type DialOpts struct {
	Server     string
	PeerID     string
	Password   string
	OTP        string
	Key        string
	Token      string
	ForceRelay bool
	Yes        bool
	ConnType   pb.ConnType
	Timeout    time.Duration
	Context    context.Context

	TrustDevice             bool
	TrustedDeviceToken      []byte
	TrustedDeviceScope      string
	OnTrustedDeviceToken    func(token []byte, scope string) error
	OnTrustedDeviceRejected func(scope string) error
	OnTrustedDeviceSkipped  func()
}

type punchResult struct {
	peerAddr    netip.AddrPort
	signedIDPk  []byte
	relayServer string
	natType     pb.NatType
	isLocal     bool
	uuid        string
	localAddr   netip.AddrPort
}

type Conn struct {
	sc              *SecureConn
	opts            DialOpts
	peerID          string
	direct          bool
	peerInfo        *pb.PeerInfo
	otpSent         bool
	peerErrors      peerErrorState
	peerIdentityKey []byte
	trustedDevice   trustedDeviceLoginState
	ctxOnce         sync.Once
	stopCtx         func()
}

func normalizeContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func contextError(ctx context.Context, err error) error {
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func debugf(format string, args ...any) {
	if os.Getenv("RDC_DEBUG") == "" {
		return
	}
	fmt.Fprintf(os.Stderr, format, args...)
}

func (c *Conn) context() context.Context {
	return normalizeContext(c.opts.Context)
}

func (c *Conn) watchContext() {
	c.ctxOnce.Do(func() {
		c.stopCtx = func() {}
		ctx := c.context()
		if ctx.Done() == nil {
			return
		}
		if ctx.Err() != nil {
			if c.sc != nil {
				_ = c.sc.Close()
			}
			return
		}
		stop := context.AfterFunc(ctx, func() {
			if c.sc != nil {
				_ = c.sc.Close()
			}
		})
		c.stopCtx = func() { stop() }
	})
}

func normalizeRendezvous(server string) string {
	if server == "" {
		return DefaultRendezvousServer
	}
	if serverIsWebSocket(server) {
		return normalizeWSServer(server)
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		return net.JoinHostPort(server, "21116")
	}
	return server
}

func normalizeRelay(server string) string {
	if _, _, err := net.SplitHostPort(server); err != nil {
		return net.JoinHostPort(server, "21117")
	}
	return server
}

// secureTcp performs the hbbs KeyExchange handshake required when a login
// token is present: the server sends sig(64)||x25519_pub(32) signed by its
// ed25519 key, the client replies with its ephemeral pubkey and a box-sealed
// session key, and the stream switches to encrypted framing. Mirrors
// secure_tcp_impl in rustdesk common.rs.
func secureTcp(ctx context.Context, conn net.Conn, serverKey string) (*SecureConn, error) {
	ctx = normalizeContext(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rsPk, err := decodeRSKey(serverKey)
	if err != nil {
		return nil, err
	}
	msg, err := readRendezvousMessage(conn)
	if err != nil {
		return nil, contextError(ctx, fmt.Errorf("hbb: read key exchange: %w", err))
	}
	ke := msg.GetKeyExchange()
	if ke == nil || len(ke.GetKeys()) != 1 {
		return nil, errors.New("hbb: expected key exchange from rendezvous")
	}
	pk, err := VerifySignedBlob(ke.GetKeys()[0], rsPk)
	if err != nil {
		return nil, err
	}
	if len(pk) != 32 {
		return nil, fmt.Errorf("hbb: invalid key exchange key length %d", len(pk))
	}
	asym, sealed, key32, err := CreateSymmetricKeyMsg(pk)
	if err != nil {
		return nil, err
	}
	resp := &pb.RendezvousMessage{
		Union: &pb.RendezvousMessage_KeyExchange{
			KeyExchange: &pb.KeyExchange{Keys: [][]byte{asym, sealed}},
		},
	}
	if err := writeRendezvousMessage(conn, resp); err != nil {
		return nil, contextError(ctx, err)
	}
	sc := NewSecureConn(conn)
	sc.SetKey(key32)
	return sc, nil
}

func writeRendezvousSecure(sc *SecureConn, msg *pb.RendezvousMessage) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = sc.Write(data)
	return err
}

func readRendezvousSecure(sc *SecureConn) (*pb.RendezvousMessage, error) {
	raw, err := sc.ReadMessage()
	if err != nil {
		return nil, err
	}
	msg := &pb.RendezvousMessage{}
	if err := decodeRendezvousMessage(raw, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

// punch connects to the rendezvous server and performs the hole-punch request.
// It may return a RelayResponse in which case uuid and relayServer are set and
// peerAddr is invalid.
func punch(server, peerID, key, token string, forceRelay bool, connType pb.ConnType, timeout time.Duration) (punchResult, error) {
	return punchContext(context.Background(), server, peerID, key, token, forceRelay, connType, timeout)
}

type natProbeResult struct {
	natType pb.NatType
}

const natProbeGrace = 100 * time.Millisecond

func punchContext(ctx context.Context, server, peerID, key, token string, forceRelay bool, connType pb.ConnType, timeout time.Duration) (punchResult, error) {
	ctx = normalizeContext(ctx)
	var res punchResult

	if serverIsWebSocket(server) {
		return punchWSContext(ctx, server, peerID, key, token, forceRelay, connType, timeout)
	}

	addr := normalizeRendezvous(server)
	var lastErr error

	natType := pb.NatType_UNKNOWN_NAT
	var natCh chan natProbeResult
	var natCancel context.CancelFunc
	if !forceRelay {
		probeCtx, cancel := context.WithCancel(ctx)
		natCancel = cancel
		defer natCancel()
		natCh = make(chan natProbeResult, 1)
		probeTimeout := minDuration(timeout, time.Second)
		go func() {
			nt, err := testNATTypeContext(probeCtx, server, probeTimeout)
			if err != nil {
				nt = pb.NatType_UNKNOWN_NAT
			}
			natCh <- natProbeResult{natType: nt}
		}()
	}
	natPending := natCh != nil
	resolveNat := func() {
		if !natPending {
			return
		}
		natPending = false
		timer := time.NewTimer(natProbeGrace)
		defer timer.Stop()
		select {
		case r := <-natCh:
			natType = r.natType
		case <-timer.C:
			natCancel()
		case <-ctx.Done():
			natCancel()
		}
	}

	dialer := net.Dialer{Timeout: timeout, Control: reuseControl}
	for i := 0; i < punchMaxTry; i++ {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		var (
			completed   bool
			terminalErr error
		)
		func() {
			conn, err := dialer.DialContext(ctx, "tcp", addr)
			if err != nil {
				if ctx.Err() != nil {
					lastErr = ctx.Err()
				} else {
					lastErr = fmt.Errorf("hbb: connect rendezvous: %w", err)
				}
				return
			}
			defer conn.Close()
			if err := ctx.Err(); err != nil {
				lastErr = err
				return
			}
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			if timeout > 0 {
				_ = conn.SetDeadline(time.Now().Add(timeout))
			}

			local := conn.LocalAddr().(*net.TCPAddr)
			res.localAddr = local.AddrPort()

			resolveNat()
			req := &pb.RendezvousMessage{
				Union: &pb.RendezvousMessage_PunchHoleRequest{
					PunchHoleRequest: &pb.PunchHoleRequest{
						Id:         peerID,
						NatType:    natType,
						LicenceKey: key,
						Token:      token,
						ConnType:   connType,
						ForceRelay: forceRelay,
						Version:    Version,
					},
				},
			}
			if forceRelay {
				req.GetPunchHoleRequest().NatType = pb.NatType_SYMMETRIC
			}

			readMsg := func() (*pb.RendezvousMessage, error) { return readRendezvousMessage(conn) }
			writeMsg := func(m *pb.RendezvousMessage) error { return writeRendezvousMessage(conn, m) }
			if token != "" {
				sc, scErr := secureTcp(ctx, conn, key)
				if scErr != nil {
					if ctx.Err() != nil {
						lastErr = ctx.Err()
					} else {
						lastErr = fmt.Errorf("hbb: secure rendezvous: %w", scErr)
					}
					return
				}
				readMsg = func() (*pb.RendezvousMessage, error) { return readRendezvousSecure(sc) }
				writeMsg = func(m *pb.RendezvousMessage) error { return writeRendezvousSecure(sc, m) }
			}

			if err := writeMsg(req); err != nil {
				if ctx.Err() != nil {
					lastErr = ctx.Err()
				} else {
					lastErr = fmt.Errorf("hbb: send punch request: %w", err)
				}
				return
			}

			for j := 0; j < 5; j++ {
				msg, err := readMsg()
				if err != nil {
					if ctx.Err() != nil {
						lastErr = ctx.Err()
					} else {
						lastErr = fmt.Errorf("hbb: read punch response: %w", err)
					}
					break
				}

				switch u := msg.GetUnion().(type) {
				case *pb.RendezvousMessage_PunchHoleResponse:
					ph := u.PunchHoleResponse
					debugf("hbb debug: punch response socket=%d failure=%v otherLen=%d relayLen=%d\n", len(ph.GetSocketAddr()), ph.GetFailure(), len(ph.GetOtherFailure()), len(ph.GetRelayServer()))
					if len(ph.GetSocketAddr()) > 0 {
						res.peerAddr = DecodeAddr(ph.GetSocketAddr())
						res.signedIDPk = ph.GetPk()
						res.relayServer = ph.GetRelayServer()
						res.natType = ph.GetNatType()
						res.isLocal = ph.GetIsLocal()
						completed = true
						return
					}
					if ph.GetOtherFailure() != "" {
						terminalErr = peerReason(ph.GetOtherFailure(), token, key)
						return
					}
					switch ph.GetFailure() {
					case pb.PunchHoleResponse_ID_NOT_EXIST:
						terminalErr = errors.New("id does not exist")
						return
					case pb.PunchHoleResponse_OFFLINE:
						terminalErr = errors.New("remote desktop is offline")
						return
					case pb.PunchHoleResponse_LICENSE_MISMATCH:
						terminalErr = errors.New("key mismatch")
						return
					case pb.PunchHoleResponse_LICENSE_OVERUSE:
						terminalErr = errors.New("key overuse")
						return
					}
					lastErr = errors.New("punch hole failed")
				case *pb.RendezvousMessage_RelayResponse:
					rr := u.RelayResponse
					res.relayServer = rr.GetRelayServer()
					res.signedIDPk = rr.GetPk()
					res.uuid = rr.GetUuid()
					if rr.GetRefuseReason() != "" {
						terminalErr = peerReason(rr.GetRefuseReason(), token, key)
						return
					}
					completed = true
					return
				case *pb.RendezvousMessage_KeyExchange:
					continue
				default:
					lastErr = fmt.Errorf("hbb: unexpected rendezvous message %T", u)
				}
			}
		}()
		if completed {
			return res, nil
		}
		if terminalErr != nil {
			return res, terminalErr
		}
		if err := ctx.Err(); err != nil {
			return res, err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no response from rendezvous server")
	}
	return res, lastErr
}

// requestRelayViaRendezvous asks hbbs to assign a relay server for force-relay
// connections.
func requestRelayViaRendezvous(server, peerID, relayServer, key, token string, secure bool, timeout time.Duration) (string, string, []byte, error) {
	return requestRelayViaRendezvousContext(context.Background(), server, peerID, relayServer, key, token, secure, timeout)
}

func requestRelayViaRendezvousContext(ctx context.Context, server, peerID, relayServer, key, token string, secure bool, timeout time.Duration) (string, string, []byte, error) {
	ctx = normalizeContext(ctx)
	if serverIsWebSocket(server) {
		return "", "", nil, errors.New("hbb: no relay server available: WebSocket rendezvous is direct-only")
	}
	addr := normalizeRendezvous(server)
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return "", "", nil, ctx.Err()
		}
		return "", "", nil, fmt.Errorf("hbb: connect rendezvous: %w", err)
	}
	defer conn.Close()
	if err := ctx.Err(); err != nil {
		return "", "", nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	uuid := newUUID()
	req := &pb.RendezvousMessage{
		Union: &pb.RendezvousMessage_RequestRelay{
			RequestRelay: &pb.RequestRelay{
				Id:          peerID,
				Uuid:        uuid,
				RelayServer: relayServer,
				LicenceKey:  key,
				Token:       token,
				Secure:      secure,
				ConnType:    pb.ConnType_DEFAULT_CONN,
			},
		},
	}
	readMsg := func() (*pb.RendezvousMessage, error) { return readRendezvousMessage(conn) }
	writeMsg := func(m *pb.RendezvousMessage) error { return writeRendezvousMessage(conn, m) }
	if token != "" {
		sc, scErr := secureTcp(ctx, conn, key)
		if scErr != nil {
			if ctx.Err() != nil {
				return "", "", nil, ctx.Err()
			}
			return "", "", nil, fmt.Errorf("hbb: secure rendezvous: %w", scErr)
		}
		readMsg = func() (*pb.RendezvousMessage, error) { return readRendezvousSecure(sc) }
		writeMsg = func(m *pb.RendezvousMessage) error { return writeRendezvousSecure(sc, m) }
	}
	if err := writeMsg(req); err != nil {
		return "", "", nil, contextError(ctx, err)
	}
	for i := 0; i < 12; i++ {
		msg, err := readMsg()
		if err != nil {
			if ctx.Err() != nil {
				return "", "", nil, ctx.Err()
			}
			break
		}
		if rr := msg.GetRelayResponse(); rr != nil {
			if rr.GetRefuseReason() != "" {
				return "", "", nil, peerReason(rr.GetRefuseReason(), token, key)
			}
			return rr.GetRelayServer(), uuid, rr.GetPk(), nil
		}
	}
	return "", "", nil, errors.New("timeout waiting for relay response")
}

func connectRelay(relayServer, peerID, uuid, key string, connType pb.ConnType, timeout time.Duration) (*SecureConn, error) {
	return connectRelayContext(context.Background(), relayServer, peerID, uuid, key, connType, timeout)
}

func connectRelayContext(ctx context.Context, relayServer, peerID, uuid, key string, connType pb.ConnType, timeout time.Duration) (*SecureConn, error) {
	ctx = normalizeContext(ctx)
	// The address comes from the rendezvous reply, which without a token is
	// plaintext, and a dial error repeats it verbatim.
	if strings.IndexFunc(relayServer, unicode.IsControl) >= 0 {
		return nil, errors.New("hbb: rendezvous returned an invalid relay server address")
	}
	addr := normalizeRelay(relayServer)
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("hbb: connect relay server: %w", err)
	}
	if err := ctx.Err(); err != nil {
		conn.Close()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	req := &pb.RendezvousMessage{
		Union: &pb.RendezvousMessage_RequestRelay{
			RequestRelay: &pb.RequestRelay{
				Id:         peerID,
				Uuid:       uuid,
				LicenceKey: key,
				ConnType:   connType,
			},
		},
	}
	if err := writeRendezvousMessage(conn, req); err != nil {
		conn.Close()
		return nil, contextError(ctx, err)
	}
	return NewSecureConn(conn), nil
}

func newUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func decodeRSKey(key string) ([]byte, error) {
	if key == "" {
		key = RS_PUB_KEY
	}
	pk, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return nil, fmt.Errorf("hbb: invalid server public key: %w", err)
	}
	if len(pk) != 32 {
		return nil, fmt.Errorf("hbb: invalid server public key length %d", len(pk))
	}
	return pk, nil
}

// Connect establishes a connection to the peer via hole punch or relay and
// performs the secure handshake. Login must still be called.
func Connect(opts DialOpts) (*Conn, error) {
	ctx := normalizeContext(opts.Context)
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	if isDirectIP(opts.PeerID) {
		return connectDirect(opts, timeout)
	}

	pr, err := punchContext(ctx, opts.Server, opts.PeerID, opts.Key, opts.Token, opts.ForceRelay, opts.ConnType, timeout)
	if err != nil {
		return nil, err
	}

	var sc *SecureConn
	var direct bool

	debugf("hbb debug: punch result peerAddr=%v relayLen=%d signedPkLen=%d\n", pr.peerAddr, len(pr.relayServer), len(pr.signedIDPk))

	if !opts.ForceRelay && pr.peerAddr.IsValid() && pr.peerAddr.Port() > 0 {
		conn, dErr := dialPunchContext(ctx, pr.localAddr, pr.peerAddr, connectTimeout(pr, timeout))
		if dErr == nil {
			if err := ctx.Err(); err != nil {
				conn.Close()
				return nil, err
			}
			sc = NewSecureConn(conn)
			direct = true
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		} else {
			debugf("hbb debug: direct punch failed: %s\n", sanitizePeerText(dErr.Error(), dialSecretForms(opts)...))
		}
	}

	if sc == nil {
		relayServer := pr.relayServer
		uuid := pr.uuid
		signedIDPk := pr.signedIDPk
		if uuid == "" {
			rs, u, pk, rErr := requestRelayViaRendezvousContext(ctx, opts.Server, opts.PeerID, pr.relayServer, opts.Key, opts.Token, len(signedIDPk) > 0, timeout)
			if rErr != nil {
				return nil, rErr
			}
			if rs != "" {
				relayServer = rs
			}
			uuid = u
			if len(pk) > 0 {
				signedIDPk = pk
			}
		}
		if relayServer == "" {
			return nil, errors.New("no relay server available")
		}
		sc, err = connectRelayContext(ctx, relayServer, opts.PeerID, uuid, opts.Key, opts.ConnType, timeout)
		if err != nil {
			return nil, err
		}
		pr.signedIDPk = signedIDPk
	}

	c := &Conn{sc: sc, opts: opts, peerID: opts.PeerID, direct: direct}
	c.watchContext()
	c.capturePeerSecrets()
	if err := c.secureHandshake(pr.signedIDPk, opts.Key); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func connectTimeout(pr punchResult, timeout time.Duration) time.Duration {
	if pr.isLocal || pr.natType == pb.NatType_SYMMETRIC {
		return minDuration(3*time.Second, timeout)
	}
	return minDuration(12*time.Second, timeout)
}

// IsDirect reports whether the peer is dialed by IP address, without a
// rendezvous server and therefore without a signed identity.
func (o DialOpts) IsDirect() bool { return isDirectIP(o.PeerID) }

func isDirectIP(peer string) bool {
	if h, p, err := net.SplitHostPort(peer); err == nil {
		if _, err := strconv.Atoi(p); err != nil {
			return false
		}
		return net.ParseIP(h) != nil
	}
	if ip := net.ParseIP(peer); ip != nil {
		return true
	}
	return false
}

// connectDirect dials a peer by IP/host directly, skipping the rendezvous
// server. These connections are unencrypted (no SignedId channel), so the
// caller must set Yes to accept the insecure connection.
func connectDirect(opts DialOpts, timeout time.Duration) (*Conn, error) {
	ctx := normalizeContext(opts.Context)
	if opts.TrustDevice {
		return nil, newTrustedDeviceError(
			"trusted_device_unsupported",
			"hbb: trusted-device enrollment is not supported on unsecured direct-IP connections",
		)
	}
	if !opts.Yes {
		return nil, errors.New("insecure direct connection to " + opts.PeerID + " requires --yes, or allow_insecure = true for this peer in the config")
	}
	addr := opts.PeerID
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "21118")
	}
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("hbb: direct connect: %w", err)
	}
	if err := ctx.Err(); err != nil {
		conn.Close()
		return nil, err
	}
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	sc := NewSecureConn(conn)
	c := &Conn{sc: sc, opts: opts, peerID: opts.PeerID, direct: true}
	c.watchContext()
	c.capturePeerSecrets()
	if err := c.secureHandshake(nil, opts.Key); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func (c *Conn) secureHandshake(signedIDPk []byte, key string) error {
	c.watchContext()
	ctx := c.context()
	if err := ctx.Err(); err != nil {
		return err
	}
	timeout := c.opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if err := c.sc.SetDeadline(time.Now().Add(timeout)); err != nil {
		return contextError(ctx, err)
	}
	rsPk, err := decodeRSKey(key)
	if err != nil {
		return err
	}

	var peerSignPk []byte
	if len(signedIDPk) > 0 {
		id, pk, vErr := VerifySignedID(signedIDPk, rsPk)
		if vErr != nil || id != c.peerID {
			return errors.New("hbb: invalid server-signed peer identity")
		}
		peerSignPk = pk
	}

	if len(peerSignPk) == 0 {
		if !c.opts.Yes {
			return errors.New("hbb: peer identity unavailable; refusing unencrypted connection (use --yes only for a trusted network)")
		}
		fmt.Fprintln(os.Stderr, "warning: connection is unencrypted and peer identity is unverified")
		return contextError(ctx, c.sendMessage(&pb.Message{}))
	}

	raw, err := c.sc.ReadMessage()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		debugf("hbb debug: read signed id: %s\n", c.PeerText(err.Error()))
		return fmt.Errorf("hbb: read signed id: %w", err)
	}
	msg := &pb.Message{}
	if err := decodePeerMessage(raw, msg); err != nil {
		return fmt.Errorf("hbb: parse message: %w", err)
	}
	sid := msg.GetSignedId()
	if sid == nil {
		return errors.New("hbb: expected signed peer identity")
	}
	id, theirPk, err := VerifySignedID(sid.GetId(), peerSignPk)
	if err != nil || id != c.peerID {
		return errors.New("hbb: invalid peer identity; refusing connection")
	}

	asym, sym, key32, err := CreateSymmetricKeyMsg(theirPk)
	if err != nil {
		return err
	}
	out := &pb.Message{
		Union: &pb.Message_PublicKey{
			PublicKey: &pb.PublicKey{
				AsymmetricValue: asym,
				SymmetricValue:  sym,
			},
		},
	}
	if err := c.sendMessage(out); err != nil {
		return contextError(ctx, err)
	}
	c.sc.SetKey(key32)
	c.peerIdentityKey = append([]byte(nil), peerSignPk...)
	debugf("hbb debug: public key sent, session key set\n")
	return nil
}

func (c *Conn) sendMessage(msg *pb.Message) error {
	if msg.GetLoginRequest() != nil {
		c.capturePeerSecrets()
	}
	data, err := proto.Marshal(msg)
	if err != nil {
		return fmt.Errorf("hbb: marshal message: %w", err)
	}
	if _, err := c.sc.Write(data); err != nil {
		return fmt.Errorf("hbb: send message: %w", err)
	}
	return nil
}

// Send writes a message on the connection.
func (c *Conn) Send(msg *pb.Message) error {
	c.watchContext()
	if err := c.sendMessage(msg); err != nil {
		return contextError(c.context(), err)
	}
	return nil
}

// Recv reads the next message on the connection.
func (c *Conn) Recv() (*pb.Message, error) {
	c.watchContext()
	raw, err := c.sc.ReadMessage()
	if err != nil {
		return nil, contextError(c.context(), err)
	}
	msg := &pb.Message{}
	if err := decodePeerMessage(raw, msg); err != nil {
		return nil, fmt.Errorf("hbb: parse message: %w", err)
	}
	debugf("hbb debug: recv msg %T\n", msg.GetUnion())
	return msg, nil
}

func hashPassword(password, salt, challenge string) []byte {
	h1 := h1ForPassword(password, salt)
	h := sha256.New()
	h.Write(h1)
	h.Write([]byte(challenge))
	return h.Sum(nil)
}

// h1ForPassword returns the intermediate h1 secret used for login hashing.
// RustDesk GUI stores remembered passwords as "00" + base64(secretbox(h1))
// keyed by the machine UUID; when the password looks like such a blob we
// decrypt it. Otherwise hash plaintext+salt.
func h1ForPassword(password, salt string) []byte {
	if strings.HasPrefix(password, "00") {
		if h1, err := decryptH1Blob(password, machineUUID()); err == nil && len(h1) == 32 {
			return h1
		}
	}
	first := sha256.Sum256([]byte(password + salt))
	return first[:]
}

// decryptH1Blob decrypts a "00"-prefixed encrypted h1 blob using the given
// machine identifier as the secretbox key (password_security.rs symmetric_crypt).
func decryptH1Blob(blob string, machineID []byte) ([]byte, error) {
	if len(blob) <= 2 || len(machineID) == 0 {
		return nil, errors.New("invalid h1 blob")
	}
	payload, err := base64.StdEncoding.DecodeString(blob[2:])
	if err != nil {
		return nil, err
	}
	var key [32]byte
	copy(key[:], machineID)
	if len(payload) >= 1+24+16 && payload[0] == 1 {
		var nonce [24]byte
		copy(nonce[:], payload[1:25])
		if open, ok := secretbox.Open(nil, payload[25:], &nonce, &key); ok {
			return open, nil
		}
	}
	// RustDesk before 1.4.7 stored no nonce and used zeros. The app keeps such
	// blobs until it saves the peer again.
	open, ok := secretbox.Open(nil, payload, new([24]byte), &key)
	if !ok {
		return nil, errors.New("h1 blob decryption failed")
	}
	return open, nil
}

func runIoreg() ([]byte, error) {
	return exec.Command(ioregPath, "-rd1", "-c", "IOPlatformExpertDevice").Output()
}

// linuxMachineIDPaths mirrors the machine_uid crate RustDesk depends on, which
// reads the dbus file first and only falls back to /etc/machine-id. The two
// differ on cloned VMs and in containers, and picking the wrong one yields a
// key that cannot decrypt GUI-stored passwords.
var linuxMachineIDPaths = []string{"/var/lib/dbus/machine-id", "/etc/machine-id"}

func machineUUIDFor(goos string, ioreg func() ([]byte, error), readFile func(string) ([]byte, error)) []byte {
	switch goos {
	case "darwin":
		out, err := ioreg()
		if err != nil {
			return nil
		}
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, `"IOPlatformUUID"`) {
				continue
			}
			idx := strings.Index(line, "=")
			if idx < 0 {
				continue
			}
			if u := strings.Trim(strings.TrimSpace(line[idx+1:]), `"`); u != "" {
				return []byte(u)
			}
		}
	case "linux":
		for _, p := range linuxMachineIDPaths {
			id, err := readFile(p)
			if err != nil {
				continue
			}
			if s := strings.TrimSpace(string(id)); s != "" {
				return []byte(s)
			}
		}
	}
	return nil
}

func randomPeerID() string {
	const digits = "0123456789"
	b := make([]byte, 9)
	if _, err := rand.Read(b); err != nil {
		return "000000000"
	}
	for i := range b {
		b[i] = digits[int(b[i])%len(digits)]
	}
	return string(b)
}

// LoginSpec carries per-kind login details.
type LoginSpec struct {
	Host       string // tunnel remote host
	Port       int32  // tunnel remote port
	Multiplex  bool
	Dir        string // file transfer remote dir
	Option     *pb.OptionMessage
	ShowHidden bool
}

// Login sends the LoginRequest for the given kind and waits for the peer's
// LoginResponse, returning the peer info on success.
func (c *Conn) Login(kind LoginKind, spec LoginSpec) (*pb.PeerInfo, error) {
	c.watchContext()
	ctx := c.context()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.capturePeerSecrets()
	defer func() {
		c.clearTrustedDeviceToken()
		c.opts.OTP = ""
	}()
	if err := c.beginTrustedDeviceLogin(); err != nil {
		return nil, err
	}
	timeout := c.opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if err := c.sc.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, contextError(ctx, err)
	}
	loginSent := false
	// The peer sends Hash{challenge, salt} immediately after the secure
	// handshake, before we send our login request.
	for received := 0; received < 128; received++ {
		msg, err := c.Recv()
		if err != nil {
			return nil, err
		}
		switch u := msg.GetUnion().(type) {
		case *pb.Message_Hash:
			hash := u.Hash
			if loginSent || hash.GetChallenge() == "" {
				return nil, errors.New("hbb: missing or repeated login challenge")
			}
			lr := &pb.LoginRequest{
				Username:   c.peerID,
				MyId:       randomPeerID(),
				MyName:     "rdcli",
				MyPlatform: "Linux",
				Version:    Version,
				Option:     spec.Option,
			}
			if c.opts.Password != "" {
				lr.Password = hashPassword(c.opts.Password, hash.GetSalt(), hash.GetChallenge())
			}
			c.applyTrustedDeviceLoginRequest(lr)
			switch kind {
			case LoginFileTransfer:
				lr.Union = &pb.LoginRequest_FileTransfer{
					FileTransfer: &pb.FileTransfer{Dir: spec.Dir, ShowHidden: spec.ShowHidden},
				}
			case LoginTunnel:
				lr.Union = &pb.LoginRequest_PortForward{
					PortForward: &pb.PortForward{Host: spec.Host, Port: spec.Port, Multiplex: spec.Multiplex},
				}
			case LoginTerminal:
				lr.Union = &pb.LoginRequest_Terminal{Terminal: &pb.Terminal{}}
			}
			if err := c.sendMessage(&pb.Message{
				Union: &pb.Message_LoginRequest{LoginRequest: lr},
			}); err != nil {
				return nil, contextError(ctx, err)
			}
			loginSent = true
		case *pb.Message_LoginResponse:
			lr := u.LoginResponse
			if !loginSent {
				return nil, errors.New("hbb: login response before login challenge")
			}
			c.noteTrustedDeviceResponse(lr)
			if errMsg := lr.GetError(); errMsg != "" {
				if err := c.handleLoginError(errMsg, kind == LoginTunnel); err != nil {
					return nil, err
				}
				continue
			}
			pi := lr.GetPeerInfo()
			if pi == nil {
				return nil, errors.New("empty peer info in login response")
			}
			if err := c.finishTrustedDeviceLogin(); err != nil {
				return nil, err
			}
			if err := c.sc.SetDeadline(time.Time{}); err != nil {
				return nil, contextError(ctx, err)
			}
			c.peerInfo = pi
			return pi, nil
		case *pb.Message_Auth_2Fa:
			return nil, errors.New("hbb: unexpected peer 2FA message")
		case *pb.Message_TestDelay:
			td := u.TestDelay
			if err := c.sendMessage(&pb.Message{
				Union: &pb.Message_TestDelay{TestDelay: td},
			}); err != nil {
				return nil, contextError(ctx, err)
			}
		case *pb.Message_Misc:
			if _, ok := u.Misc.GetUnion().(*pb.Misc_CloseReason); ok {
				return nil, errors.New("hbb: peer closed connection during login")
			}
		}
	}
	return nil, errors.New("hbb: too many messages before login completed")
}

// HandleLoginError handles a LoginResponse error after a login request was sent.
// A nil result means one OTP response was sent, not that login succeeded.
func (c *Conn) HandleLoginError(message string) error {
	return c.handleLoginError(message, c.opts.ConnType == pb.ConnType_PORT_FORWARD)
}

func (c *Conn) handleLoginError(message string, tunnel bool) error {
	c.capturePeerSecrets()
	otp := c.opts.OTP
	c.opts.OTP = ""
	c.trustedDevice.responseToken = nil
	if handled, err := c.trustedDeviceHandleLoginError(message, otp); handled {
		return err
	}
	trimmed := strings.TrimSpace(message)
	switch message {
	case "Wrong Password":
		return errors.New("hbb: Wrong Password")
	case "Empty Password":
		return errors.New("hbb: Empty Password")
	case "No Password Access":
		return errors.New("hbb: No Password Access")
	case "No permission of IP tunneling":
		return errors.New("hbb: No permission of IP tunneling")
	}
	if tunnel {
		if text := c.muxPeerText(trimmed); text != "" {
			return errors.New("hbb: " + text)
		}
	}
	if trimmed == "No permission of IP tunneling" {
		return errors.New("hbb: No permission of IP tunneling")
	}
	return errors.New("hbb: peer rejected login")
}

func (c *Conn) PeerInfo() *pb.PeerInfo {
	return c.peerInfo
}

func (c *Conn) Direct() bool {
	return c.direct
}

func (c *Conn) SetRaw() {
	c.sc.SetRaw()
}

func (c *Conn) ReadRaw(p []byte) (int, error) {
	c.watchContext()
	n, err := c.sc.Read(p)
	return n, contextError(c.context(), err)
}

func (c *Conn) WriteRaw(p []byte) (int, error) {
	c.watchContext()
	n, err := c.sc.Write(p)
	return n, contextError(c.context(), err)
}

func (c *Conn) Close() error {
	c.watchContext()
	if c.stopCtx != nil {
		c.stopCtx()
	}
	if c.sc == nil {
		return nil
	}
	return c.sc.Close()
}
