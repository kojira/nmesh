package core

import (
	"testing"
	"time"
)

// runQuerySchedule は、偽の時計で、途絶えた相手が残り続けたときに送る時刻（きっかけからの経過）を並べる。
func runQuerySchedule(net bool, until time.Duration) []time.Duration {
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	q := newQuerySchedule(t0, net)
	var out []time.Duration
	for at := time.Duration(0); at <= until; {
		out = append(out, at)
		at += q.next(t0.Add(at))
	}
	return out
}

func TestQueryScheduleNetworkChange(t *testing.T) {
	got := runQuerySchedule(true, 20*time.Minute)
	s := time.Second
	m := time.Minute
	want := []time.Duration{0, 5 * s, 15 * s, 30 * s, 1 * m, 2 * m, 3 * m, 4 * m, 5 * m, 6 * m, 7 * m, 8 * m, 9 * m, 10 * m, 15 * m, 20 * m}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	n := 0
	for _, at := range got {
		if at <= 10*time.Minute {
			n++
		}
	}
	if n != 14 {
		t.Fatalf("queries in the first 10 minutes = %d, want 14", n)
	}
}

func TestQueryScheduleShort(t *testing.T) {
	got := runQuerySchedule(false, 12*time.Minute)
	s := time.Second
	want := []time.Duration{0, 5 * s, 20 * s, 80 * s, 80*s + 5*time.Minute, 80*s + 10*time.Minute}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

// 予定より遅れて送っても（1秒ごとの見回り）、きっかけからの時刻に合わせ、10分を過ぎたら5分ごとにする。
func TestQueryScheduleLateTicks(t *testing.T) {
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	q := newQuerySchedule(t0, true)
	if d := q.next(t0.Add(7 * time.Second)); d != 8*time.Second {
		t.Fatalf("after 7s: next %v, want 8s", d)
	}
	if d := q.next(t0.Add(150 * time.Second)); d != 30*time.Second {
		t.Fatalf("after 150s: next %v, want 30s", d)
	}
	if d := q.next(t0.Add(601 * time.Second)); d != queryIdleEvery {
		t.Fatalf("after 601s: next %v, want %v", d, queryIdleEvery)
	}
	if !q.idle || q.inNetWindow(t0.Add(602*time.Second)) {
		t.Fatal("schedule should be idle after the window")
	}
}

// 最悪の場合でも、問い合わせはどの1分にも relayPublishPerMin を大きく下回る。
func TestQueryScheduleUnderPublishCap(t *testing.T) {
	got := runQuerySchedule(true, 30*time.Minute)
	for i, a := range got {
		n := 0
		for _, b := range got[i:] {
			if b-a < time.Minute {
				n++
			}
		}
		if n > 4 {
			t.Fatalf("%d queries within a minute from %v", n, a)
		}
	}
	if relayPublishPerMin < 30 {
		t.Fatalf("relayPublishPerMin = %d", relayPublishPerMin)
	}
}

func TestQueryScheduleInNetWindow(t *testing.T) {
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	q := newQuerySchedule(t0, true)
	if !q.inNetWindow(t0.Add(9 * time.Minute)) {
		t.Fatal("want in window at 9m")
	}
	if q.inNetWindow(t0.Add(10 * time.Minute)) {
		t.Fatal("want out of window at 10m")
	}
	s := newQuerySchedule(t0, false)
	if s.inNetWindow(t0) {
		t.Fatal("short schedule has no window")
	}
}
