package alert

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

// Batching defaults.
const (
	DefaultBatchQuiet   = 2 * time.Minute
	DefaultBatchMaxWait = 10 * time.Minute

	batchMinBackoff = time.Minute
	batchMaxBackoff = time.Hour
	flushTimeout    = 30 * time.Second
)

// Enqueuer is implemented by alerters that deliver asynchronously. Enqueue
// reports whether anything was queued. When it was, the caller must leave
// its "not yet delivered" state in place: the alerter reports delivery
// through its own callback.
type Enqueuer interface {
	Enqueue(ctx context.Context, report *scanner.Report, target Target) (queued bool, err error)
	// Queued reports whether an alert for the digest is waiting to be sent.
	Queued(digest string) bool
}

// Batcher collects the new findings of many scans and posts them to Slack
// as one message. It flushes when no new image has been queued for Quiet, or
// at the latest MaxWait after the first queued image. A failed post is
// retried with backoff (1m, 2m ... 1h) and nothing is dropped, but the queue
// is held in memory. After a restart the caller re-announces from its own
// record of undelivered alerts.
//
// It runs as a manager Runnable (Start). Because Runnables need leader
// election by default, it only runs on the leader, where the scan controller
// that queues alerts runs too.
type Batcher struct {
	Slack   *SlackAlerter
	Quiet   time.Duration
	MaxWait time.Duration

	// OnDelivered is called after Slack accepted a message, with the scans
	// it covered. It is called without the Batcher's lock held, so a newer
	// scan of the same digest may already be pending: compare GeneratedAt.
	OnDelivered func(ctx context.Context, delivered []Delivery)
	// OnSent is called once per message Slack accepted.
	OnSent func()
	// OnFailed is called after a failed post, with the digests still queued.
	OnFailed func(err error, digests []string)

	mu       sync.Mutex
	queue    map[string]batchItem // by digest; a newer scan replaces an older one
	first    time.Time            // when the oldest queued item arrived
	last     time.Time            // when the newest queued item arrived
	failures int
	retryAt  time.Time
	wake     chan struct{}
}

// Delivery identifies a delivered scan: the digest and the scan time of the
// report whose findings were sent.
type Delivery struct {
	Digest      string
	GeneratedAt time.Time
}

// NewBatcher returns a Batcher with the default windows.
func NewBatcher(s *SlackAlerter) *Batcher {
	return &Batcher{Slack: s, Quiet: DefaultBatchQuiet, MaxWait: DefaultBatchMaxWait}
}

func (b *Batcher) init() {
	if b.queue == nil {
		b.queue = map[string]batchItem{}
	}
	if b.wake == nil {
		b.wake = make(chan struct{}, 1)
	}
}

// Notify implements Alerter.
func (b *Batcher) Notify(ctx context.Context, report *scanner.Report, target Target) error {
	_, err := b.Enqueue(ctx, report, target)
	return err
}

// Enqueue implements Enqueuer. Findings that were already announced are
// dropped as in SlackAlerter.Notify. If none is left, any queued alert for the
// digest is withdrawn (the newer scan supersedes it) and false is returned.
func (b *Batcher) Enqueue(_ context.Context, report *scanner.Report, target Target) (bool, error) {
	if report == nil {
		return false, nil
	}
	now := b.Slack.now()
	findings := b.Slack.selectNew(report.ImageDigest, report.Findings, now)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.init()
	if len(findings) == 0 {
		delete(b.queue, report.ImageDigest)
		return false, nil
	}
	if len(b.queue) == 0 {
		b.first = now
	}
	b.last = now
	rep := *report
	b.queue[report.ImageDigest] = batchItem{report: &rep, findings: findings, target: target}
	select {
	case b.wake <- struct{}{}:
	default:
	}
	return true, nil
}

// Queued implements Enqueuer.
func (b *Batcher) Queued(digest string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.queue[digest]
	return ok
}

// Forget implements Forgetter.
func (b *Batcher) Forget(digest, vulnID, pkg string) { b.Slack.Forget(digest, vulnID, pkg) }

// dueAt is when the queue should be flushed; zero when it is empty.
func (b *Batcher) dueAt() time.Time {
	if len(b.queue) == 0 {
		return time.Time{}
	}
	due := b.last.Add(b.Quiet)
	if limit := b.first.Add(b.MaxWait); limit.Before(due) {
		due = limit
	}
	if b.retryAt.After(due) {
		due = b.retryAt
	}
	return due
}

// Start runs the flush loop until ctx is done, then makes one last attempt
// to deliver what is queued.
func (b *Batcher) Start(ctx context.Context) error {
	b.mu.Lock()
	b.init()
	wake := b.wake
	b.mu.Unlock()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		b.mu.Lock()
		due := b.dueAt()
		b.mu.Unlock()
		wait := time.Hour
		if !due.IsZero() {
			wait = due.Sub(b.Slack.now())
		}
		if wait <= 0 {
			b.flushWithTimeout(ctx)
			continue
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			// Shutting down: try once more, without the cancelled context.
			b.flushWithTimeout(context.WithoutCancel(ctx))
			return nil
		case <-wake:
		case <-timer.C:
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}
}

func (b *Batcher) flushWithTimeout(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, flushTimeout)
	defer cancel()
	_ = b.Flush(ctx)
}

// Flush posts everything queued as one message now.
func (b *Batcher) Flush(ctx context.Context) error {
	now := b.Slack.now()
	b.mu.Lock()
	b.init()
	var items []batchItem
	var digests []string
	for d, it := range b.queue {
		// Re-check against what was announced since it was queued.
		it.findings = b.Slack.selectNew(d, it.findings, now)
		if len(it.findings) == 0 {
			continue
		}
		items = append(items, it)
		digests = append(digests, d)
	}
	sent := make(map[string]batchItem, len(b.queue))
	for d, it := range b.queue {
		sent[d] = it
	}
	b.mu.Unlock()
	sort.Strings(digests)

	var err error
	if len(items) > 0 {
		err = b.Slack.post(ctx, buildBatchPayload(items, b.Slack.format(now)))
	}

	b.mu.Lock()
	if err != nil {
		b.failures++
		b.retryAt = now.Add(backoff(b.failures))
		b.mu.Unlock()
		if b.OnFailed != nil {
			b.OnFailed(err, digests)
		}
		return err
	}
	for _, it := range items {
		b.Slack.markNotified(it.report.ImageDigest, it.findings, now)
	}
	// Drop what was sent, unless a newer scan replaced it during the post.
	var delivered []Delivery
	for d, it := range sent {
		if cur, ok := b.queue[d]; ok && cur.report == it.report {
			delete(b.queue, d)
			delivered = append(delivered, Delivery{Digest: d, GeneratedAt: it.report.GeneratedAt})
		}
	}
	b.failures = 0
	b.retryAt = time.Time{}
	if len(b.queue) > 0 {
		b.first, b.last = now, now
	}
	b.mu.Unlock()
	sort.Slice(delivered, func(i, j int) bool { return delivered[i].Digest < delivered[j].Digest })
	if len(items) > 0 && b.OnSent != nil {
		b.OnSent()
	}
	if len(delivered) > 0 && b.OnDelivered != nil {
		b.OnDelivered(ctx, delivered)
	}
	return nil
}

func backoff(failures int) time.Duration {
	d := batchMinBackoff
	for i := 1; i < failures && d < batchMaxBackoff; i++ {
		d *= 2
	}
	if d > batchMaxBackoff {
		d = batchMaxBackoff
	}
	return d
}
