// ABOUTME: Encrypted (current-spec) transport for the protocol Client: Noise
// ABOUTME: handshake, hello/activate session setup, and the binary message loop.
package protocol

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/Sendspin/sendspin-go/pkg/protocol/secure"
	"github.com/Sendspin/sendspin-go/pkg/protocol/session"
)

// audioChunkSendAheadSize is the send_ahead field that follows the timestamp
// in an encrypted-transport audio chunk.
const audioChunkSendAheadSize = 4

// SecureConfig enables the encrypted Sendspin transport (client/init, Noise
// KKpsk2, server/hello → client/hello → server/activate). Without it the
// Client speaks the legacy plaintext client/hello handshake.
type SecureConfig struct {
	// Identity is the client's long-term Curve25519 identity. Its public key
	// is the client_id servers see, so it must persist across restarts.
	Identity *secure.Identity
	// Store holds the pairing PSK and pairing records. Required: every
	// client must offer the pairing PSK method.
	Store *secure.ClientStore
	// UnpairedAccess admits servers without a pairing record (guest access).
	// Music Assistant approves guest players automatically.
	UnpairedAccess bool
	// OutputDelayMs is the extra delay beyond the audio port (0-5000).
	OutputDelayMs int
	// RequiredLeadTimeMs is the startup lead the player needs.
	RequiredLeadTimeMs int
	// MinBufferMs is the ongoing buffer the player needs to absorb jitter.
	MinBufferMs int
	// SupportedCommands lists the player commands the server may send.
	// Nil defaults to volume and mute.
	SupportedCommands []string
}

// IsSecure reports whether the client uses the encrypted transport.
func (c *Client) IsSecure() bool { return c.config.Secure != nil }

// ActiveRoles returns the roles the server activated on the encrypted
// transport, or the server/hello roles on the legacy one.
func (c *Client) ActiveRoles() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.config.Secure == nil {
		if c.serverHello == nil {
			return nil
		}
		return append([]string(nil), c.serverHello.ActiveRoles...)
	}
	return append([]string(nil), c.activeRoles...)
}

// MarkClockSynced tells the client that clock synchronization is
// established. On the encrypted transport a player sends its initial
// client/state only after that, so this releases the stored state. It is a
// no-op on the legacy transport, which sends its state during the handshake.
func (c *Client) MarkClockSynced() error {
	if c.config.Secure == nil {
		return nil
	}
	c.mu.Lock()
	c.clockSynced = true
	c.mu.Unlock()
	return c.sendSecureState()
}

func (c *Client) startSecure() error {
	c.mu.RLock()
	ws := c.conn
	c.mu.RUnlock()
	if ws == nil {
		return fmt.Errorf("no connection: use NewClientFromConn or Connect before Start")
	}
	sc := c.config.Secure
	if sc.Identity == nil || sc.Store == nil {
		c.Close()
		return fmt.Errorf("secure transport requires an identity and a credential store")
	}

	sconn, si, err := secure.ClientHandshake(ws, secure.ClientHandshakeConfig{
		Identity:            sc.Identity,
		SelectPSKByCategory: sc.Store.SelectPSK,
		SentinelFallback:    true,
	})
	if err != nil {
		c.Close()
		return fmt.Errorf("noise handshake failed: %w", err)
	}

	hello := c.buildSecureHello()
	sess, err := session.EstablishClient(sconn, session.ClientConfig{
		Hello:       hello,
		PSKCategory: sessionCategory(sconn.PSKCategory()),
	})
	if err != nil {
		c.Close()
		return fmt.Errorf("session setup failed: %w", err)
	}

	c.mu.Lock()
	c.sconn = sconn
	c.secureHello = hello
	c.pairingIndex = 0
	c.activeRoles = append([]string(nil), sess.ActiveRoles...)
	c.serverHello = &ServerHello{
		ServerID:    si.ServerID,
		Name:        sess.ServerName,
		Version:     si.Version,
		ActiveRoles: append([]string(nil), sess.ActiveRoles...),
	}
	c.mu.Unlock()
	log.Printf("Encrypted session with %q (server %s, %s PSK), active roles %v, activities %v",
		sess.ServerName, si.ServerID, sessionCategory(sconn.PSKCategory()), sess.ActiveRoles, sess.Activate.Activities)
	if hasActivity(sess.Activate.Activities, session.ActivityPairing) {
		go c.handlePairingActivate(sess.Activate)
	}

	pp, pw, ww := pingPeriod, pongWait, writeWait
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(pw))
	})
	if err := ws.SetReadDeadline(time.Now().Add(pw)); err != nil {
		c.Close()
		return fmt.Errorf("set read deadline: %w", err)
	}

	go c.readSecureMessages()
	go c.pingLoop(pp, ww)
	return nil
}

func (c *Client) buildSecureHello() session.ClientHello {
	roles := c.config.SupportedRoles
	if len(roles) == 0 {
		// Artwork and visualizer are not wired to the current binary
		// layouts yet, so the default advertises only what works.
		roles = []string{"player@v1", "metadata@v1", "controller@v1"}
	}
	hello := session.ClientHello{
		Name:           c.config.Name,
		SupportedRoles: roles,
		SupportedPairMethods: map[string]session.PairMethodDescriptor{
			session.PairMethodPairingPSK: {Locations: []string{"operator"}},
		},
		UnpairedAccess: session.UnpairedAccess{Enabled: c.config.Secure.UnpairedAccess},
	}
	di := c.config.DeviceInfo
	if di != (DeviceInfo{}) {
		hello.DeviceInfo = &session.DeviceInfo{
			ProductName:     di.ProductName,
			Manufacturer:    di.Manufacturer,
			SoftwareVersion: di.SoftwareVersion,
		}
	}
	if containsRole(roles, "player@v1") {
		formats := make([]session.AudioFormat, 0, len(c.config.PlayerV1Support.SupportedFormats))
		for _, f := range c.config.PlayerV1Support.SupportedFormats {
			formats = append(formats, session.AudioFormat{
				Codec: f.Codec, Channels: f.Channels, SampleRate: f.SampleRate, BitDepth: f.BitDepth,
			})
		}
		hello.PlayerSupport = &session.PlayerSupport{
			SupportedFormats: formats,
			BufferCapacity:   c.config.PlayerV1Support.BufferCapacity,
		}
	}
	return hello
}

// secureState is the encrypted transport's client/state payload.
type secureState struct {
	Available bool               `json:"available"`
	Player    *securePlayerState `json:"player,omitempty"`
}

type securePlayerState struct {
	Volume             int      `json:"volume"`
	Muted              bool     `json:"muted"`
	OutputDelayMs      int      `json:"output_delay_ms"`
	RequiredLeadTimeMs int      `json:"required_lead_time_ms"`
	MinBufferMs        int      `json:"min_buffer_ms"`
	SupportedCommands  []string `json:"supported_commands"`
}

// sendSecureState sends the stored player state as a full client/state, once
// clock sync is established and the server has activated a role.
func (c *Client) sendSecureState() error {
	c.mu.RLock()
	ready := c.clockSynced && len(c.activeRoles) > 0
	st := c.lastState
	playerActive := containsRole(c.activeRoles, "player@v1")
	sc := c.config.Secure
	c.mu.RUnlock()
	if !ready {
		return nil
	}

	msg := secureState{Available: st.State != "external_source" && st.State != "error"}
	if playerActive {
		cmds := sc.SupportedCommands
		if cmds == nil {
			cmds = []string{"volume", "mute"}
		}
		msg.Player = &securePlayerState{
			Volume:             st.Volume,
			Muted:              st.Muted,
			OutputDelayMs:      sc.OutputDelayMs,
			RequiredLeadTimeMs: sc.RequiredLeadTimeMs,
			MinBufferMs:        sc.MinBufferMs,
			SupportedCommands:  cmds,
		}
	}
	return c.sendJSON(Message{Type: "client/state", Payload: msg})
}

func (c *Client) readSecureMessages() {
	defer c.Close()
	for {
		select {
		case <-c.ctx.Done():
			return
		default:
		}

		c.mu.RLock()
		sconn := c.sconn
		c.mu.RUnlock()
		if sconn == nil {
			return
		}
		msgType, payload, err := sconn.ReadMessage()
		if err != nil {
			log.Printf("Read error: %v", err)
			return
		}
		if msgType == secure.MsgTypeJSON {
			c.handleSecureJSON(payload)
			continue
		}
		c.handleSecureBinary(msgType, payload)
	}
}

func (c *Client) handleSecureJSON(data []byte) {
	var env struct {
		Type    string          `json:"type"`
		Payload json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		log.Printf("Failed to parse JSON message: %v", err)
		return
	}
	switch env.Type {
	case "server/activate":
		var act session.ServerActivate
		if err := json.Unmarshal(env.Payload, &act); err != nil {
			log.Printf("Failed to parse server/activate: %v", err)
			return
		}
		c.applyActivate(act)
	case "noise/handshake":
		c.handleRehandshake(data)
	case "server/pair-finalize":
		c.handlePairFinalize()
	case "pair/abort":
		log.Printf("Server aborted pairing: %s", string(env.Payload))
		c.mu.Lock()
		c.pendingLongTerm = nil
		c.mu.Unlock()
	case "server/unpair":
		c.handleUnpair()
	case "server/hello":
		// Sent once per connection.
	default:
		c.handleJSONMessage(data)
	}
}

// applyActivate tracks the active roles across server/activate messages and
// sends the state the newly active roles require.
func (c *Client) applyActivate(act session.ServerActivate) {
	c.mu.Lock()
	prev := c.activeRoles
	sconn := c.sconn
	hello := c.secureHello
	c.mu.Unlock()
	if sconn == nil {
		return
	}

	var methods []string
	for m := range hello.SupportedPairMethods {
		methods = append(methods, m)
	}
	verdict := session.JudgeActivate(sessionCategory(sconn.PSKCategory()), act, session.ClientAdmissionState{
		UnpairedAccessEnabled: hello.UnpairedAccess.Enabled,
		OfferedPairMethods:    methods,
		ActiveRolesInEffect:   prev,
	})
	if verdict.Goodbye != "" {
		log.Printf("Rejecting server/activate %+v: goodbye %s", act, verdict.Goodbye)
		_ = c.sendJSON(Message{Type: "client/goodbye", Payload: ClientGoodbye{Reason: string(verdict.Goodbye)}})
		c.Close()
		return
	}

	c.mu.Lock()
	if act.ActiveRoles != nil {
		c.activeRoles = append([]string(nil), (*act.ActiveRoles)...)
	}
	if !session.PlaybackCapable(sessionCategory(sconn.PSKCategory()), act.Activities, hello.UnpairedAccess.Enabled) {
		// Persisted roles on a connection that is no longer playback-capable
		// are treated as empty.
		c.activeRoles = nil
	}
	now := c.activeRoles
	pairing := hasActivity(act.Activities, session.ActivityPairing)
	if !pairing {
		// A server/activate without 'pairing' ends any attempt; a PSK
		// delivered but not acknowledged is discarded.
		c.pendingLongTerm = nil
	}
	c.mu.Unlock()

	if verdict.PairAbort != "" {
		c.mu.Lock()
		c.pairingIndex++
		c.mu.Unlock()
		log.Printf("Aborting pairing %+v: %s", act.Pairing, verdict.PairAbort)
		_ = c.sendJSON(Message{Type: "pair/abort", Payload: map[string]string{"reason": string(verdict.PairAbort)}})
	} else if pairing {
		c.handlePairingActivate(act)
	}

	added := false
	for _, r := range now {
		if !containsRole(prev, r) {
			added = true
		}
	}
	if containsRole(prev, "player@v1") && !containsRole(now, "player@v1") {
		// A removed stream role stops its output and clears its buffers.
		select {
		case c.StreamEnd <- StreamEnd{Roles: []string{"player"}}:
		case <-c.ctx.Done():
		}
	}
	if added {
		if err := c.sendSecureState(); err != nil {
			log.Printf("Failed to send client/state: %v", err)
		}
	}
}

func (c *Client) handleSecureBinary(msgType byte, payload []byte) {
	switch {
	case msgType == AudioChunkMessageType:
		if len(payload) < 8+audioChunkSendAheadSize {
			log.Printf("Invalid audio chunk: too short")
			c.Close()
			return
		}
		ts := int64(binary.BigEndian.Uint64(payload[:8]))
		select {
		case c.AudioChunks <- AudioChunk{Timestamp: ts, Data: payload[8+audioChunkSendAheadSize:]}:
		case <-c.ctx.Done():
		}
	case msgType >= ArtworkChannel0MessageType && msgType <= ArtworkChannel3MessageType:
		if len(payload) < 8 {
			return
		}
		select {
		case c.ArtworkChunks <- ArtworkChunk{
			Channel:   int(msgType) - ArtworkChannel0MessageType,
			Timestamp: int64(binary.BigEndian.Uint64(payload[:8])),
			Data:      payload[8:],
		}:
		case <-c.ctx.Done():
		}
	default:
		// Binary types for roles we did not activate are discarded.
	}
}

// sessionCategory maps a psk_category code to the session's PSK category.
func sessionCategory(code secure.PSKCode) session.PSKCategory {
	switch code {
	case secure.PSKCodeLongTerm:
		return session.PSKLongTerm
	case secure.PSKCodePairing:
		return session.PSKPairing
	default:
		return session.PSKSentinel
	}
}

func hasActivity(list []session.Activity, a session.Activity) bool {
	for _, x := range list {
		if x == a {
			return true
		}
	}
	return false
}

// handlePairingActivate runs the client side of the pairing PSK flow for an
// admissible pairing server/activate: client/pair-init and client/pair-finalize
// go out back to back, carrying a fresh long-term PSK that is persisted only
// once server/pair-finalize confirms the server stored its half.
func (c *Client) handlePairingActivate(act session.ServerActivate) {
	c.mu.Lock()
	c.pairingIndex++
	index := c.pairingIndex
	sconn := c.sconn
	c.mu.Unlock()

	if act.PairMethod() != session.PairMethodPairingPSK || sconn == nil || sconn.PSKCategory() != secure.PSKCodePairing {
		log.Printf("Aborting pairing: method %q on a %s session", act.PairMethod(), sessionCategory(sconn.PSKCategory()))
		_ = c.sendJSON(Message{Type: "pair/abort", Payload: map[string]string{"reason": "method_not_supported"}})
		return
	}
	lt, err := secure.NewPSK()
	if err != nil {
		log.Printf("Pairing: %v", err)
		return
	}
	c.mu.Lock()
	c.pendingLongTerm = &lt
	c.mu.Unlock()
	log.Printf("Pairing with server %s (pairing PSK flow)", sconn.PeerID())
	if err := c.sendJSON(Message{Type: "client/pair-init", Payload: map[string]int{"pairing_index": index}}); err != nil {
		log.Printf("Pairing: send client/pair-init: %v", err)
		return
	}
	if err := c.sendJSON(Message{Type: "client/pair-finalize", Payload: map[string]string{"long_term_psk": lt.String()}}); err != nil {
		log.Printf("Pairing: send client/pair-finalize: %v", err)
	}
}

func (c *Client) handlePairFinalize() {
	c.mu.Lock()
	lt := c.pendingLongTerm
	c.pendingLongTerm = nil
	sconn := c.sconn
	c.mu.Unlock()
	if lt == nil || sconn == nil {
		log.Printf("Ignoring server/pair-finalize without a pairing attempt")
		return
	}
	if err := c.config.Secure.Store.PutRecord(sconn.PeerID(), *lt, sconn.PeerID()); err != nil {
		log.Printf("Pairing: persist record: %v", err)
		return
	}
	log.Printf("Paired with server %s", sconn.PeerID())
}

// handleRehandshake answers a server-initiated in-band re-handshake. The new
// keys take effect after our message 2; a lookup miss fails the connection.
func (c *Client) handleRehandshake(envelope []byte) {
	c.mu.Lock()
	sconn := c.sconn
	c.mu.Unlock()
	if sconn == nil {
		return
	}
	if err := sconn.RehandshakeRespondByCategory(envelope, c.config.Secure.Store.SelectPSK); err != nil {
		log.Printf("Re-handshake failed: %v", err)
		c.Close()
		return
	}
	c.mu.Lock()
	c.pairingIndex = 0
	c.mu.Unlock()
	log.Printf("Re-handshake complete: session now keyed by %s PSK", sessionCategory(sconn.PSKCategory()))
}

// handleUnpair drops this server's pairing record on a paired session and
// closes with goodbye 'unpaired'; an unpaired session ignores it.
func (c *Client) handleUnpair() {
	c.mu.Lock()
	sconn := c.sconn
	c.mu.Unlock()
	if sconn == nil || sconn.PSKCategory() != secure.PSKCodeLongTerm {
		return
	}
	if err := c.config.Secure.Store.RemoveRecord(sconn.PeerID()); err != nil {
		log.Printf("Unpair: %v", err)
	}
	log.Printf("Server %s unpaired this client", sconn.PeerID())
	_ = c.sendJSON(Message{Type: "client/goodbye", Payload: ClientGoodbye{Reason: "unpaired"}})
	c.Close()
}

// PairingToken returns the version-0 pairing token an operator enters into
// a server to pair with this client, or "" without a secure config.
func (c *Client) PairingToken() string {
	if c.config.Secure == nil {
		return ""
	}
	return PairingToken(c.config.Secure)
}

// PairingToken renders the version-0 pairing token for a secure config.
func PairingToken(sc *SecureConfig) string {
	if sc == nil || sc.Identity == nil || sc.Store == nil {
		return ""
	}
	tok, err := secure.EncodePairingPSKToken(sc.Identity.PublicKey(), sc.Store.PairingPSK())
	if err != nil {
		return ""
	}
	return tok
}
