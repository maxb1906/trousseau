package score

import (
	"testing"

	"github.com/maxb1906/trousseau/internal/checks"
	"github.com/maxb1906/trousseau/internal/testlab"
)

func TestScore(t *testing.T) {
	v := Compute(checks.Evaluate(checks.NewCtx(testlab.Vulnerable().Snapshot, checks.Options{})))
	if v.Score >= 40 || v.Grade != "E" || len(v.Families) != 4 || v.Counts.Critical == 0 {
		t.Fatalf("vulnerable: %+v", v)
	}
	c := Compute(checks.Evaluate(checks.NewCtx(testlab.Clean().Snapshot, checks.Options{})))
	if c.Score != 100 || c.Grade != "A" || c.Counts.Fail != 0 || c.Coverage < 95 {
		t.Fatalf("clean: %+v", c)
	}
	if Grade(-1) != "-" || Grade(89) != "B" || Grade(39) != "E" {
		t.Fatal("grades")
	}
}

func TestTopActions(t *testing.T) {
	rs := checks.Evaluate(checks.NewCtx(testlab.Vulnerable().Snapshot, checks.Options{}))
	top := TopActions(rs, 10)
	if len(top) != 10 {
		t.Fatalf("%d actions", len(top))
	}
	if top[0].Severity != checks.Critical || top[0].Effort != 1 {
		t.Fatalf("first action %+v", top[0])
	}
	for i := 1; i < len(top); i++ {
		if top[i].Impact > top[i-1].Impact {
			t.Fatal("not sorted")
		}
	}
}
