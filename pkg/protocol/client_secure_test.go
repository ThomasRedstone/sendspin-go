// ABOUTME: Loopback tests for the Client's encrypted transport against the
// ABOUTME: in-repo server-side handshake and session layer.
package protocol

import (
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sendspin/sendspin-go/pkg/protocol/secure"
	"github.com/Sendspin/sendspin-go/pkg/protocol/session"
	"github.com/gorilla/websocket"
)

// secureServer accepts one connection, runs the server handshake and session
// setup with unpaired playback, and hands the session to the test.
func secureServer(t *testing.T) (addr string, sessions <-chan *session.ServerSession) {
	t.Helper()
	serverID, _ := secure.GenerateIdentity()
	ch := make(chan *session.ServerSession, 1)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn, _, err := secure.ServerHandshake(ws, secure.ServerHandshakeConfig{Identity: serverID})
		if err != nil {
			t.Errorf("server handshake: %v", err)
			return
		}
		sess, err := session.EstablishServer(conn, session.ServerConfig{
			ServerName:        "loopback",
			PSKCategory:       session.PSKSentinel,
			InitialActivities: []session.Activity{session.ActivityPlayback},
		})
		if err != nil {
			t.Errorf("establish server: %v", err)
			return
		}
		ch <- sess
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), ch
}

func newSecureTestClient(t *testing.T, addr string) *Client {
	t.Helper()
	id, err := secure.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	store, err := secure.LoadOrCreateClientStore(filepath.Join(t.TempDir(), "creds.json"))
	if err != nil {
		t.Fatal(err)
	}
	return NewClient(Config{
		ServerAddr: addr,
		Name:       "secure-test",
		PlayerV1Support: PlayerV1Support{
			SupportedFormats: []AudioFormat{{Codec: "pcm", Channels: 2, SampleRate: 48000, BitDepth: 16}},
			BufferCapacity:   1 << 20,
		},
		SupportedRoles: []string{"player@v1"},
		Secure: &SecureConfig{
			Identity: id, Store: store, UnpairedAccess: true,
			RequiredLeadTimeMs: 200, MinBufferMs: 150,
		},
	})
}

func TestSecureClient_HelloStateAndAudio(t *testing.T) {
	addr, sessions := secureServer(t)
	c := newSecureTestClient(t, addr)
	if err := c.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()

	var sess *session.ServerSession
	select {
	case sess = <-sessions:
	case <-time.After(5 * time.Second):
		t.Fatal("no server session")
	}
	if _, ok := sess.Hello.SupportedPairMethods[session.PairMethodPairingPSK]; !ok {
		t.Errorf("client/hello does not offer pairing_psk: %+v", sess.Hello.SupportedPairMethods)
	}
	if !sess.Hello.UnpairedAccess.Enabled {
		t.Error("client/hello does not advertise unpaired access")
	}
	if got := c.ActiveRoles(); len(got) != 1 || got[0] != "player@v1" {
		t.Fatalf("active roles = %v", got)
	}

	// No client/state before clock sync; then a full state with timing.
	if err := c.SendState(PlayerState{State: "synchronized", Volume: 40, Muted: true}); err != nil {
		t.Fatal(err)
	}
	if err := c.MarkClockSynced(); err != nil {
		t.Fatal(err)
	}
	typ, payload, err := sess.Conn.ReadMessage()
	if err != nil || typ != secure.MsgTypeJSON {
		t.Fatalf("read client/state: type=%d err=%v", typ, err)
	}
	var st struct {
		Type    string
		Payload struct {
			Available bool `json:"available"`
			Player    *struct {
				Volume             int  `json:"volume"`
				Muted              bool `json:"muted"`
				RequiredLeadTimeMs int  `json:"required_lead_time_ms"`
				MinBufferMs        int  `json:"min_buffer_ms"`
			} `json:"player"`
		}
	}
	if err := json.Unmarshal(payload, &st); err != nil {
		t.Fatal(err)
	}
	if st.Type != "client/state" || !st.Payload.Available || st.Payload.Player == nil ||
		st.Payload.Player.Volume != 40 || !st.Payload.Player.Muted ||
		st.Payload.Player.RequiredLeadTimeMs != 200 || st.Payload.Player.MinBufferMs != 150 {
		t.Fatalf("unexpected client/state: %s", payload)
	}

	// Audio chunk: timestamp, send_ahead, then audio bytes.
	chunk := make([]byte, 12+4)
	binary.BigEndian.PutUint64(chunk[:8], 123456)
	binary.BigEndian.PutUint32(chunk[8:12], 5000)
	copy(chunk[12:], []byte{1, 2, 3, 4})
	if err := sess.Conn.WriteMessage(AudioChunkMessageType, chunk); err != nil {
		t.Fatal(err)
	}
	select {
	case ac := <-c.AudioChunks:
		if ac.Timestamp != 123456 || string(ac.Data) != string([]byte{1, 2, 3, 4}) {
			t.Fatalf("audio chunk = %+v", ac)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no audio chunk")
	}
}

func TestSecureClient_RoleRemovalEndsStream(t *testing.T) {
	addr, sessions := secureServer(t)
	c := newSecureTestClient(t, addr)
	if err := c.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	sess := <-sessions

	if err := sess.Reactivate([]session.Activity{}, &[]string{}); err != nil {
		t.Fatal(err)
	}
	select {
	case end := <-c.StreamEnd:
		if len(end.Roles) != 1 || end.Roles[0] != "player" {
			t.Fatalf("stream end = %+v", end)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("removing player@v1 did not end the player stream")
	}
}
