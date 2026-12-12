package core

import "time"

// 問い合わせ（req）を送る間隔。README の「リレーを使うときのマナー」と数字を合わせること。
var (
	// queryRetryShort は、名簿の変化・鍵の更新などのあとの送り直し（前の送信からの間）。
	queryRetryShort = []time.Duration{5 * time.Second, 15 * time.Second, 60 * time.Second}
	// queryRetryNet は、起動・ネットワークの変化のあとの送り直し（きっかけからの時刻）。
	// そのあとは queryNetEvery の倍数の時刻に、queryNetWindow まで送る。
	queryRetryNet = []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second, 60 * time.Second}
)

const (
	queryNetEvery  = time.Minute
	queryNetWindow = 10 * time.Minute
	queryIdleEvery = 5 * time.Minute // それ以外で、途絶えた相手がいるあいだの間隔
)

// querySchedule は、きっかけ（start）からの問い合わせの間隔を決める。時計は呼ぶ側が渡す。
// 全員とつながったら、呼ぶ側が送るのをやめて idle にする。
type querySchedule struct {
	start time.Time
	net   bool // 起動・ネットワークの変化のとき
	idle  bool // 送り直しを終えた（このあとは queryIdleEvery ごと）
	sent  int  // short のとき、きっかけから送った数
}

func newQuerySchedule(now time.Time, net bool) querySchedule {
	return querySchedule{start: now, net: net}
}

// inNetWindow は、ネットワークの変化のあとの送り直しの途中か。
func (q *querySchedule) inNetWindow(now time.Time) bool {
	return q.net && !q.idle && now.Sub(q.start) < queryNetWindow
}

// next は、now に問い合わせを1つ送ったとして、次に送るまでの間（途絶えた相手が残っていれば）。
func (q *querySchedule) next(now time.Time) time.Duration {
	if q.idle {
		return queryIdleEvery
	}
	if q.net {
		el := now.Sub(q.start)
		for _, at := range queryRetryNet {
			if at > el {
				return at - el
			}
		}
		at := (el/queryNetEvery + 1) * queryNetEvery
		if at <= queryNetWindow {
			return at - el
		}
		q.idle = true
		return queryIdleEvery
	}
	if q.sent < len(queryRetryShort) {
		q.sent++
		return queryRetryShort[q.sent-1]
	}
	q.idle = true
	return queryIdleEvery
}
