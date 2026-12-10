package nmesh

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/kojira/nmesh/core"
)

// 一覧、オン・オフ、同時にオンにできる数（§21.7）、作る・抜ける（起動していないとき）。
func TestNetworksEnableLimitLeave(t *testing.T) {
	top := t.TempDir()
	if _, err := core.Init(top); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := 0; i < MaxEnabledNetworks+1; i++ {
		out, err := CreateNetwork(top, "phone", fmt.Sprintf("n%d", i), fmt.Sprintf("n%d.test", i))
		if err != nil {
			t.Fatal(err)
		}
		var r joinResult
		json.Unmarshal([]byte(out), &r)
		if r.Admin == nil || r.Network == "" || r.Disabled != (i == MaxEnabledNetworks) {
			t.Fatal("作った結果", i, out)
		}
		ids = append(ids, r.Network)
	}
	list := func() []core.NetEntry {
		s, err := Networks(top)
		if err != nil {
			t.Fatal(err)
		}
		var l []core.NetEntry
		json.Unmarshal([]byte(s), &l)
		return l
	}
	on := func() int {
		n := 0
		for _, e := range list() {
			if e.Enabled {
				n++
			}
		}
		return n
	}
	if len(list()) != MaxEnabledNetworks+1 || on() != MaxEnabledNetworks {
		t.Fatal("一覧", len(list()), on())
	}
	last := ids[MaxEnabledNetworks]
	if err := SetNetworkEnabled(top, last, true); err != ErrTooManyNetworks {
		t.Fatal("5つ目をオンにできた", err)
	}
	if err := SetNetworkEnabled(top, ids[0], false); err != nil {
		t.Fatal(err)
	}
	if err := SetNetworkEnabled(top, last, true); err != nil || on() != MaxEnabledNetworks {
		t.Fatal("1つオフにしたあとオンにできない", err)
	}
	if err := LeaveNetwork(top, ids[1]); err != nil || len(list()) != MaxEnabledNetworks {
		t.Fatal("抜ける", err)
	}
	if s, _ := Networks(t.TempDir()); s != "[]" {
		t.Fatal("空の一覧", s)
	}
}
