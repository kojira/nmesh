//go:build !race

package core

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/kojira/nmesh/core/nip44x"
	"github.com/nbd-wtf/go-nostr"
)

// rawNIP46Client は ws:// の口に直接つなぐ NIP-46 の頼む側（go-nostr の nip46 は NIP-44 の平文が 64KB まで）。
// 包むのは nip44x（長い前置き）。
type rawNIP46Client struct {
	t      *testing.T
	ws     *websocket.Conn
	sk, pk string
	signer string
	ck     [32]byte
}

func (f *localFixture) rawClient(ctx context.Context) *rawNIP46Client {
	f.t.Helper()
	ws, _, err := websocket.Dial(ctx, "ws://"+f.ls.Addr()+"/", nil)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { ws.CloseNow() })
	ws.SetReadLimit(4 << 20)
	c := &rawNIP46Client{t: f.t, ws: ws, sk: nostr.GeneratePrivateKey(), signer: f.signerPub(f.owner)}
	c.pk, _ = nostr.GetPublicKey(c.sk)
	if c.ck, err = nip44x.GenerateConversationKey(c.signer, c.sk); err != nil {
		f.t.Fatal(err)
	}
	c.write(ctx, `["REQ","s",{"kinds":[24133],"#p":["`+c.pk+`"]}]`)
	return c
}

func (c *rawNIP46Client) write(ctx context.Context, msg string) {
	c.t.Helper()
	if err := c.ws.Write(ctx, websocket.MessageText, []byte(msg)); err != nil {
		c.t.Fatal(err)
	}
}

// rpc は依頼を送り、答えの result と、答えのイベントの content（NIP-44）の長さを返す。
func (c *rawNIP46Client) rpc(ctx context.Context, id, method string, params []string) (string, int) {
	c.t.Helper()
	b, _ := json.Marshal(nip46Request{ID: id, Method: method, Params: params})
	ct, err := nip44x.Encrypt(string(b), c.ck)
	if err != nil {
		c.t.Fatal(err)
	}
	ev := nostr.Event{Kind: KindNIP46, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"p", c.signer}}, Content: ct}
	ev.Sign(c.sk)
	env, _ := (&nostr.EventEnvelope{Event: ev}).MarshalJSON()
	c.write(ctx, string(env))
	for {
		_, msg, err := c.ws.Read(ctx)
		if err != nil {
			c.t.Fatal(err)
		}
		switch e := nostr.ParseMessage(string(msg)).(type) {
		case *nostr.OKEnvelope:
			if !e.OK {
				c.t.Fatal("OK false:", e.Reason)
			}
		case *nostr.EventEnvelope:
			if ok, _ := e.Event.CheckSignature(); !ok || e.Event.PubKey != c.signer {
				c.t.Fatal("答えの署名が不正")
			}
			plain, err := nip44x.Decrypt(e.Event.Content, c.ck)
			if err != nil {
				c.t.Fatal(err)
			}
			var resp nip46Response
			json.Unmarshal([]byte(plain), &resp)
			if resp.ID != id {
				continue
			}
			if resp.Error != "" {
				c.t.Fatal(method, resp.Error)
			}
			return resp.Result, len(e.Event.Content)
		}
	}
}

// 大きなフォローリスト：約 80KB の kind 3 の sign_event が、NIP-44 の長い前置き（65536 バイト以上の平文）で
// ws:// の口を通り、本人の鍵で署名されて返る（答えも 64KB を超える）。
func TestLocalSignerLargeSignEvent(t *testing.T) {
	f := newLocalFixture(t, SignerPolicyAuto)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := f.rawClient(ctx)
	_, secret, _ := strings.Cut(f.bunker(false), "&secret=")
	if res, _ := c.rpc(ctx, "1", "connect", []string{c.signer, secret}); res != "ack" && res != secret {
		t.Fatal("connect:", res)
	}
	tags := nostr.Tags{}
	for i := 0; len(tags)*80 < 80<<10; i++ {
		pk, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
		tags = append(tags, nostr.Tag{"p", pk, "wss://relay" + strconv.Itoa(i%10) + ".example.com"})
	}
	ev := nostr.Event{Kind: 3, CreatedAt: nostr.Now(), Tags: tags, Content: ""}
	body, _ := json.Marshal(ev)
	if len(body) < 80<<10 {
		t.Fatal("小さすぎる", len(body))
	}
	res, contentLen := c.rpc(ctx, "2", "sign_event", []string{string(body)})
	var got nostr.Event
	if err := json.Unmarshal([]byte(res), &got); err != nil {
		t.Fatal(err)
	}
	if got.PubKey != f.owner || got.Kind != 3 || len(got.Tags) != len(tags) || !got.CheckID() {
		t.Fatal("ちがうイベント")
	}
	if ok, _ := got.CheckSignature(); !ok {
		t.Fatal("署名が不正")
	}
	if len(res) <= 65535 || contentLen <= 64<<10 {
		t.Fatal("答えが 64KB を超えていない", len(res), contentLen)
	}
}

// 1.5MiB を超えるメッセージは読まずに接続を閉じる。
func TestLocalSignerMessageLimit(t *testing.T) {
	f := newLocalFixture(t, SignerPolicyAuto)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := f.rawClient(ctx)
	c.write(ctx, `["EVENT",{"content":"`+strings.Repeat("a", signerMaxMessage)+`"}]`)
	for {
		_, msg, err := c.ws.Read(ctx)
		if err != nil {
			if ctx.Err() != nil {
				t.Fatal("上限を超えたメッセージで接続が閉じない")
			}
			return
		}
		if strings.HasPrefix(string(msg), `["OK"`) || strings.HasPrefix(string(msg), `["NOTICE"`) {
			t.Fatal("上限を超えたメッセージを読んだ", string(msg[:20]))
		}
	}
}

// 取っておく答えは全体で signerHeldMaxBytes まで（古いものから捨てる）。
func TestSignerRelayHeldBytesCap(t *testing.T) {
	r := newSignerRelay(nil, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 切れた接続
	c := &signerConn{r: r, ctx: ctx, subs: map[string]nostr.Filters{}}
	big := strings.Repeat("a", 1<<20)
	for i := 0; i < 10; i++ {
		r.reply(c, "client", &nostr.Event{Content: big, Tags: nostr.Tags{{"n", strconv.Itoa(i)}}})
	}
	total := 0
	for _, h := range r.held {
		total += len(h.ev.Content)
	}
	if total > signerHeldMaxBytes || len(r.held) != signerHeldMaxBytes/(1<<20) || r.held[len(r.held)-1].ev.Tags[0][1] != "9" {
		t.Fatal(len(r.held), total)
	}
}
