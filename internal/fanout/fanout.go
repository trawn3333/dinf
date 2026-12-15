// Package fanout runs bounded parallel work that stops launching new tasks
// when the context is cancelled. Each task must return when ctx is done.
package fanout

import (
	"context"
	"sync"
)

// Do runs fn for i in [0, n). At most limit calls run at once.
func Do(ctx context.Context, limit, n int, fn func(context.Context, int)) {
	if n <= 0 {
		return
	}
	if limit < 1 {
		limit = 1
	}
	if limit > n {
		limit = n
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, limit)
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Done()
			wg.Wait()
			return
		}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			fn(ctx, i)
		}(i)
	}
	wg.Wait()
}
