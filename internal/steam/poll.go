package steam

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"
)

// failureThreshold is how many consecutive polling failures trigger one
// error notification.
const failureThreshold = 3

// Poller runs one polling iteration at a time and applies the configured
// confirmation action.
type Poller struct {
	// List fetches the pending confirmations.
	List func(context.Context) ([]Confirmation, error)
	// Accept accepts one confirmation.
	Accept func(context.Context, Confirmation) error
	// Action selects notify, autoconfirm or silent behavior.
	Action Action
	// OnNew reports newly seen confirmations (notify and autoconfirm).
	OnNew func([]Confirmation)
	// OnError reports a polling failure once per failure streak.
	OnError func(error)
	// OnConfirmed reports each auto-accepted confirmation.
	OnConfirmed func(Confirmation)
	// Throttle delays between individual confirmation operations; it
	// defaults to 1000ms plus up to 500ms of jitter.
	Throttle func()

	consecutiveFailures int
}

// Step runs one polling iteration.
func (p *Poller) Step(ctx context.Context) error {
	newConfirmations, err := p.List(ctx)
	if err != nil {
		p.consecutiveFailures++
		if p.consecutiveFailures == failureThreshold && p.OnError != nil {
			p.OnError(err)
		}
		return err
	}
	p.consecutiveFailures = 0

	if len(newConfirmations) == 0 {
		return nil
	}

	if p.Action == ActionNotify && p.OnNew != nil {
		p.OnNew(newConfirmations)
		return nil
	}

	// WinAuth accepts all pending confirmations in reverse order.
	for index := len(newConfirmations) - 1; index >= 0; index-- {
		confirmation := newConfirmations[index]
		if p.Throttle != nil {
			p.Throttle()
		}
		if err := p.Accept(ctx, confirmation); err != nil {
			return err
		}
		if p.OnConfirmed != nil {
			p.OnConfirmed(confirmation)
		}
	}
	if p.Action == ActionAutoConfirm && p.OnNew != nil {
		p.OnNew(newConfirmations)
	}
	return nil
}

// DefaultThrottle sleeps 1000ms plus up to 500ms of jitter.
func DefaultThrottle() {
	time.Sleep(time.Second + time.Duration(rand.IntN(500))*time.Millisecond)
}

// ErrCancelled reports a cancelled polling run.
var ErrCancelled = errors.New("steam: polling cancelled")
