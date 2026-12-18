package model

import "encoding/json"

// MarshalJSON omits queried_at and elapsed_ms unless --timestamps was set.
// Those fields change on every run and drown diffs of an unchanged domain.
func (r Report) MarshalJSON() ([]byte, error) {
	type alias Report
	a := alias(r)
	if !r.Options.Timestamps {
		a.QueriedAt = ""
		a.ElapsedMS = 0
	}
	return json.Marshal(a)
}
