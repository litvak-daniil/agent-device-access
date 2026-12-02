package clock

import (
	"math"
	"math/big"
	"testing"
	"time"
)

// A Date header in year 9999 gives an offset that time.Time.Sub caps at the largest Duration (292 years); one in
// 1970 gives about -57 years. A sum of two such offsets does not fit a Duration.
const (
	capped     = time.Duration(math.MaxInt64)
	from1970   = -57 * 365 * 24 * time.Hour
	far        = 200 * 365 * 24 * time.Hour
	nanosecond = time.Nanosecond
)

func exactMidpoint(a, b time.Duration) *big.Int {
	sum := new(big.Int).Add(big.NewInt(int64(a)), big.NewInt(int64(b)))
	return sum.Quo(sum, big.NewInt(2))
}

func TestTheMedianOfFarOffsetsDoesNotOverflow(t *testing.T) {
	cases := [][]time.Duration{ // each sorted, an even count
		{capped, capped},
		{far, far + time.Hour},
		{from1970, capped}, // a + (b-a)/2 overflows here too: b-a is 349 years
		{-capped, -capped},
		{time.Second, 3 * time.Second},
		{-3 * nanosecond, 4 * nanosecond},
		{time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second},
	}
	for _, values := range cases {
		got := median(values)
		middle := len(values) / 2
		want := exactMidpoint(values[middle-1], values[middle])
		if diff := new(big.Int).Sub(big.NewInt(int64(got)), want); diff.CmpAbs(big.NewInt(1)) > 0 {
			t.Errorf("median of %v is %v, want %v within 1 ns", values, got, want)
		}
	}
}

func TestTwoSourcesCenturiesApartDoNotAgree(t *testing.T) {
	local := time.Unix(1_800_000_000, 0)
	c := stoppedClock(local)
	c.Observe("https://g1", "Thu, 01 Jan 1970 00:00:00 GMT")
	c.Observe("https://g2", "Fri, 31 Dec 9999 23:59:59 GMT")
	if c.Settled() {
		t.Fatalf("two sources 8000 years apart agreed; the corrected time is %v", c.Now())
	}
	if group := largestAgreeingGroup([]time.Duration{from1970, capped}); len(group) != 1 {
		t.Fatalf("the group of %v and %v holds %d offsets, want 1", from1970, capped, len(group))
	}
}
