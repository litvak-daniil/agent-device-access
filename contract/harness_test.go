// Package contract is the black-box contract suite of CONTRACT.md v3: the node as a process of the binary built from
// this tree, the board and the channel as the fakes of internal/fakes, the owner and a sender in this process.
package contract

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/channel"
	"github.com/litvak-daniil/agent-device-access/internal/fakes"
	"github.com/litvak-daniil/agent-device-access/keys"
	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/wire"
)

const (
	nodeName = "lab-pi-1"
	// The suite runs the node's board loops on short intervals; join writes the production ones (300 s, 3600 s),
	// which node/node_test.go TestEnvTextAndUnitText pins and the flow test on the VM runs.
	ownerRecordEveryS = 1
	reannounceEveryS  = 3
)

var (
	binary     string // the binary built from this tree, in TestMain
	nodeBinary string // the binary the node runs: this one, or DEVICE_ACCESS_TEST_NODE (another build, for compatibility)
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "device-access-contract-")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "device-access")
	if runtime.GOOS == "windows" {
		binary += ".exe" // os/exec runs a file of an absolute path on Windows only by an extension of PATHEXT
	}
	build := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-X github.com/litvak-daniil/agent-device-access/node.Version=test", "-o", binary, "../cmd/device-access")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		panic(fmt.Sprintf("go build: %v\n%s", err, out))
	}
	nodeBinary = binary
	if other := os.Getenv("DEVICE_ACCESS_TEST_NODE"); other != "" {
		nodeBinary = other
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// stand is two fake gateways and two fake relays.
type stand struct {
	gateways []*fakes.Gateway
	relays   []*fakes.Relay
}

func newStand(t *testing.T) *stand {
	s := &stand{gateways: []*fakes.Gateway{fakes.NewGateway(), fakes.NewGateway()}, relays: []*fakes.Relay{fakes.NewRelay(), fakes.NewRelay()}}
	t.Cleanup(func() {
		for _, g := range s.gateways {
			g.Stop()
		}
		for _, r := range s.relays {
			r.Stop()
		}
	})
	return s
}

func (s *stand) gatewayURLs() []string {
	var urls []string
	for _, g := range s.gateways {
		urls = append(urls, g.URL())
	}
	return urls
}

func (s *stand) relayURLs() []string {
	var urls []string
	for _, r := range s.relays {
		urls = append(urls, r.URL())
	}
	return urls
}

// nodeProcess is `device-access run` in a folder of its own.
type nodeProcess struct {
	t        *testing.T
	dir      string
	env      []string
	gateways []string // the node's PKARR_GATEWAYS, where up looks for its device record
	port     int
	cmd      *exec.Cmd
	done     chan struct{} // closed when the process has exited
	nodeKey  string
}

func newNode(t *testing.T, s *stand, ownerKey ed25519.PublicKey, kinds string) *nodeProcess {
	dir := t.TempDir()
	port := freePort(t)
	// PATH, as a service manager gives its services one (systemd, Windows's service control manager): cmd.exe finds a
	// program such as the ping of shell_windows_test.go on it.
	n := &nodeProcess{t: t, dir: dir, port: port, gateways: s.gatewayURLs(), env: []string{
		"PATH=" + os.Getenv("PATH"), "NODE_NAME=" + nodeName, "OWNER_KEY=" + wire.B64(ownerKey),
		"PKARR_GATEWAYS=" + strings.Join(s.gatewayURLs(), ","), "NOSTR_RELAYS=" + strings.Join(s.relayURLs(), ","),
		"NODE_STATE_DIR=" + filepath.Join(dir, "state"), fmt.Sprintf("DIRECT_ADDR=127.0.0.1:%d", port),
		"ALLOWED_KINDS=" + kinds, fmt.Sprintf("OWNER_RECORD_EVERY_S=%d", ownerRecordEveryS), fmt.Sprintf("REANNOUNCE_EVERY_S=%d", reannounceEveryS),
	}}
	t.Cleanup(n.stop)
	return n
}

func freePort(t *testing.T) int {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func (n *nodeProcess) start() {
	log, err := os.OpenFile(filepath.Join(n.dir, "node.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		n.t.Fatal(err)
	}
	cmd := exec.Command(nodeBinary, "run")
	cmd.Env, cmd.Stdout, cmd.Stderr = n.env, log, log
	if err := cmd.Start(); err != nil {
		n.t.Fatal(err)
	}
	done := make(chan struct{})
	n.cmd, n.done = cmd, done
	go func() { _ = cmd.Wait(); log.Close(); close(done) }()
}

// up waits until a relay holds the node's subscription and a gateway serves its device record, and remembers the node
// key: a sender needs both before it sends an order (send reads the record first). The node subscribes on the relays
// and publishes the record at once and in no fixed order (node.Run starts Link.start and Board.run side by side), so
// link_up alone does not say that the record is there. After a restart the record of the instance before serves as
// well: same node key, same relays.
func (n *nodeProcess) up() bool {
	linked := waitFor(20*time.Second, func() bool {
		var health struct {
			NodeKey string `json:"node_key"`
			LinkUp  bool   `json:"link_up"`
		}
		if n.call("GET", "/health", nil, &health) != 200 {
			return false
		}
		n.nodeKey = health.NodeKey
		return health.LinkUp
	})
	if !linked {
		return false
	}
	if !waitFor(20*time.Second, n.onBoard) {
		n.t.Logf("node %s subscribed, but no gateway served its device record within 20 s", n.nodeKey)
		return false
	}
	return true
}

// onBoard: a gateway serves a device record under the node key whose signature checks, as sender.record reads it.
func (n *nodeProcess) onBoard() bool {
	key, err := wire.PublicKey(n.nodeKey)
	if err != nil {
		return false
	}
	packet, _ := (&pkarr.Client{Gateways: n.gateways, HTTP: http.DefaultClient}).GetNewest(context.Background(), key)
	if packet == nil {
		return false
	}
	_, err = records.ParseDevice(key, *packet)
	return err == nil
}

// stop ends the node as a service manager does: SIGTERM, which the node does not catch, so it ends at once. Windows
// has no SIGTERM; there Kill (TerminateProcess) ends it the same way.
func (n *nodeProcess) stop() {
	if n.cmd != nil && !n.exited() {
		if runtime.GOOS == "windows" {
			_ = n.cmd.Process.Kill()
		} else {
			_ = n.cmd.Process.Signal(syscall.SIGTERM)
		}
		waitFor(10*time.Second, n.exited)
	}
}

func (n *nodeProcess) kill() {
	_ = n.cmd.Process.Kill()
	waitFor(10*time.Second, n.exited)
}

func (n *nodeProcess) exited() bool {
	select {
	case <-n.done:
		return true
	default:
		return false
	}
}

func (n *nodeProcess) log() string {
	raw, _ := os.ReadFile(filepath.Join(n.dir, "node.log"))
	return string(raw)
}

func (n *nodeProcess) lines(name string) int {
	raw, err := os.ReadFile(filepath.Join(n.dir, "state", name))
	if err != nil {
		return 0
	}
	return strings.Count(string(raw), "\n")
}

// call is one request to the node's direct port; it returns the status, 0 when the port does not answer.
func (n *nodeProcess) call(method, path string, body, out any) int {
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = strings.NewReader(string(raw))
	}
	req, _ := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", n.port, path), reader)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func (n *nodeProcess) journal() []map[string]any {
	var entries []map[string]any
	n.call("GET", "/journal", nil, &entries)
	return entries
}

func waitFor(limit time.Duration, condition func() bool) bool {
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if condition() {
			return true
		}
	}
	return false
}

// sender is the owner's and one sender's side in memory: tokens, orders, the owner record, the channel.
type sender struct {
	t         *testing.T
	s         *stand
	node      *nodeProcess
	owner     ed25519.PrivateKey
	key       ed25519.PrivateKey
	transport keys.Transport
	ownerTS   uint64
}

func newSender(t *testing.T, s *stand) *sender {
	_, owner, _ := ed25519.GenerateKey(rand.Reader)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	transport, err := keys.Derive(key.Seed())
	if err != nil {
		t.Fatal(err)
	}
	return &sender{t: t, s: s, owner: owner, key: key, transport: transport}
}

func (s *sender) ownerKey() ed25519.PublicKey { return s.owner.Public().(ed25519.PublicKey) }

func newID() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)
}

type tokenOptions struct {
	hosts []wire.HostEntry
	kinds []string
	ttl   time.Duration
}

func (s *sender) token(opts tokenOptions) string {
	if opts.hosts == nil {
		opts.hosts = []wire.HostEntry{{Name: nodeName, Key: s.node.nodeKey}}
	}
	if opts.kinds == nil {
		opts.kinds = []string{"echo", "sleep", "info", "exec"}
	}
	if opts.ttl == 0 {
		opts.ttl = time.Hour
	}
	blob, err := wire.Sign(s.owner, wire.Token{V: wire.Version, Typ: "token", Sub: "claude", SenderKey: wire.B64(s.key.Public().(ed25519.PublicKey)),
		Hosts: opts.hosts, Kinds: opts.kinds, Exp: float64(time.Now().Add(opts.ttl).Unix()), Jti: newID()})
	if err != nil {
		s.t.Fatal(err)
	}
	return blob
}

type orderOptions struct {
	signer   ed25519.PrivateKey
	issuedAt time.Time
}

func (s *sender) message(token, kind string, args map[string]any, opts ...orderOptions) wire.OrderMessage {
	opt := orderOptions{signer: s.key, issuedAt: time.Now()}
	if len(opts) > 0 {
		opt = opts[0]
		if opt.signer == nil {
			opt.signer = s.key
		}
	}
	if args == nil {
		args = map[string]any{"text": "hello"}
	}
	raw := map[string]json.RawMessage{}
	for name, value := range args {
		raw[name], _ = json.Marshal(value)
	}
	order, err := wire.Sign(opt.signer, wire.Order{V: wire.Version, Typ: "order", OrderID: newID(), Host: nodeName, Kind: kind, Args: raw,
		IssuedAt: float64(opt.issuedAt.UnixNano()) / 1e9, ReplyX25519: wire.B64(s.transport.X25519.PublicKey().Bytes())})
	if err != nil {
		s.t.Fatal(err)
	}
	return wire.OrderMessage{Token: token, Order: order}
}

func orderID(message wire.OrderMessage) string {
	peeked, _ := wire.PeekOrder(message.Order)
	return peeked.ID
}

func (s *sender) record() (records.Device, bool) {
	key, err := wire.PublicKey(s.node.nodeKey)
	if err != nil {
		return records.Device{}, false
	}
	packet, _ := (&pkarr.Client{Gateways: s.s.gatewayURLs(), HTTP: http.DefaultClient}).GetNewest(context.Background(), key)
	if packet == nil {
		return records.Device{}, false
	}
	record, err := records.ParseDevice(key, *packet)
	return record, err == nil
}

type outcome struct {
	answer *wire.Answer
	blob   string
	err    error
}

// send delivers through the channel; the answer is checked against the node key.
func (s *sender) send(message wire.OrderMessage, patience time.Duration) outcome {
	record, ok := s.record()
	if !ok {
		return outcome{err: fmt.Errorf("no device record on the board")}
	}
	link, err := channel.Open(s.transport, record)
	if err != nil {
		return outcome{err: err}
	}
	defer link.Close()
	blob, err := link.Deliver(message, patience)
	if err != nil {
		return outcome{err: err}
	}
	key, _ := wire.PublicKey(s.node.nodeKey)
	var answer wire.Answer
	if err := wire.Open(key, blob, &answer); err != nil {
		return outcome{blob: blob, err: fmt.Errorf("the answer is not signed by the node key")}
	}
	return outcome{answer: &answer, blob: blob}
}

// direct sends to the node's direct port, which answers 503 until the node's time sources agree (E28).
func (s *sender) direct(message wire.OrderMessage) wire.Answer {
	var reply struct {
		Answer string `json:"answer"`
	}
	waitFor(10*time.Second, func() bool { return s.node.call("POST", "/orders", message, &reply) != http.StatusServiceUnavailable })
	key, _ := wire.PublicKey(s.node.nodeKey)
	var answer wire.Answer
	if err := wire.Open(key, reply.Answer, &answer); err != nil {
		s.t.Fatalf("the direct answer is not signed by the node: %v", err)
	}
	return answer
}

func (s *sender) runsOf(message wire.OrderMessage) int {
	id, count := orderID(message), 0
	for _, entry := range s.node.journal() {
		if entry["order_id"] == id {
			count++
		}
	}
	return count
}

func (s *sender) publishOwner(revSeq int64, jtis []string) {
	s.ownerTS = max(uint64(time.Now().UnixMicro()), s.ownerTS+1)
	v, err := pkarr.BuildRecord(s.ownerKey(), records.OwnerEntries(revSeq, jtis))
	if err != nil {
		s.t.Fatal(err)
	}
	packet, _ := pkarr.Sign(s.owner, s.ownerTS, v)
	for _, result := range (&pkarr.Client{Gateways: s.s.gatewayURLs(), HTTP: http.DefaultClient}).PutAll(context.Background(), s.ownerKey(), packet) {
		if !result.OK() {
			s.t.Fatalf("owner record: %v", result)
		}
	}
}

func jtiOf(token string) string {
	var payload wire.Token
	_ = wire.Peek(token, &payload)
	return payload.Jti
}

func output(o outcome) string {
	if o.answer == nil {
		return ""
	}
	return o.answer.Output
}

func reason(o outcome) string {
	if o.answer == nil {
		return fmt.Sprintf("no answer: %v", o.err)
	}
	return o.answer.Reason
}
