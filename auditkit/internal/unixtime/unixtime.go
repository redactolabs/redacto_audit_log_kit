// Package unixtime holds the kits' rule for event and query times: a value up to
// 1e12 is Unix seconds, anything larger Unix nanoseconds.
package unixtime

import "math"

const (
	secondsCutoff  = 1_000_000_000_000
	nanosPerSecond = 1_000_000_000
)

func Nanoseconds(v int64) int64 {
	if v > secondsCutoff {
		return v
	}
	return v * nanosPerSecond
}

// OverflowsAsSeconds reports whether v, taken as seconds, no longer fits in int64
// nanoseconds.
func OverflowsAsSeconds(v int64) bool {
	return v > math.MaxInt64/nanosPerSecond && v <= secondsCutoff
}
