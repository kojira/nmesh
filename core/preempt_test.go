package core

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

var preemptSink int

//go:noinline
func preemptSpin(n int) int {
	s := 0
	for i := 0; i < n; i++ { // 関数を呼ばないループ：止めるには非同期の割り込み（シグナル）が要る
		s += i*i ^ s
	}
	return s
}

// TestAsyncPreemption は、関数を呼ばないループが動いていても GC の stop-the-world が終わることを確かめる。
//
// Mac で `go build -tags ios` すると、runtime.GOOS は "ios" になるのに、ランタイムのアセンブリは
// darwin のままになる。Go は iOS 向けに sigaltstack を使わず、darwin の sigtramp はスタックを
// 切り替えないので、割り込みのシグナルが効かない。その結果、GC が全体を止めたまま戻らなくなり、
// nmesh は起動の途中で固まった（DESIGN §16）。iOS 用は GOOS=ios（gomobile か、シミュレータの SDK）で
// ビルドし、シミュレータで動かす（ios/sim-test.sh がこのテストもシミュレータで動かす）。
//
// 止まると、同じプロセスではタイマーも動かないので、子プロセスで動かして外から時間を測る。
func TestAsyncPreemption(t *testing.T) {
	if os.Getenv("NMESH_PREEMPT_CHILD") == "1" {
		go func() {
			for {
				preemptSink += preemptSpin(1 << 30)
			}
		}()
		for i := 0; i < 20; i++ {
			runtime.GC()
		}
		return
	}
	if strings.Contains(os.Getenv("GODEBUG"), "asyncpreemptoff=1") {
		t.Skip("asyncpreemptoff=1")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestAsyncPreemption$", "-test.count=1")
	cmd.Env = append(os.Environ(), "NMESH_PREEMPT_CHILD=1")
	if err := cmd.Start(); err != nil {
		t.Skip("子プロセスを起動できません:", err) // iOS のシミュレータの中など
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		cmd.Process.Kill()
		<-done
		t.Fatalf("GC が終わらない（非同期の割り込みが効いていない。GOOS=%s。Mac で -tags ios を付けていないか）", runtime.GOOS)
	}
}
