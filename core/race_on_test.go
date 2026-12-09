//go:build race

package core

// raceEnabled: -race では netstack がとても遅い（約 100KB/s）ので、大きな転送のテストは小さくする。
const raceEnabled = true
