package dnsx

import (
	"errors"
	"testing"
)

func TestClassifyAXFR(t *testing.T) {
	cases := []struct {
		err  error
		n    int
		want string
	}{
		{err: nil, n: 12, want: "allowed"},
		{err: nil, n: 0, want: "failed"},
		{err: errors.New("dns: REFUSED"), n: 0, want: "refused"},
		{err: errors.New("notauth"), n: 0, want: "refused"},
		{err: errors.New("i/o timeout"), n: 0, want: "timeout"},
		{err: errors.New("connection reset by peer"), n: 0, want: "refused"},
		{err: errors.New("closed"), n: 40, want: "allowed"},
	}
	for _, tc := range cases {
		if got := classifyAXFR(tc.err, tc.n); got != tc.want {
			t.Errorf("classify(%v, %d) = %s, want %s", tc.err, tc.n, got, tc.want)
		}
	}
}
