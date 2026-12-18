package command_test

import (
	"context"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.farcloser.world/mdns/internal/command"
	"go.farcloser.world/mdns/mdnstest"
)

// closing is a standard output that is read for so many lines, and then
// by no one.
type closing struct {
	lines atomic.Int32
	reads int32
}

func (c *closing) Write(p []byte) (int, error) {
	if c.lines.Add(1) > c.reads {
		return 0, io.ErrClosedPipe
	}

	return len(p), nil
}

// A supervisor that reads what the command says, and then goes: the
// command ends as failed, saying why, with goodbye said for what it
// announced. It announced on, to no one who knew of it, and a pipe that
// was closed ended it with no goodbye.
func TestNoOneReadsWhatIsSaidAnyMore(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var (
			network mdnstest.Network
			err     buffer
		)

		watching := watch(t, &network)
		code := make(chan int, 1)

		ctx, stop := context.WithCancel(context.WithoutCancel(t.Context()))
		defer stop()

		go func() {
			code <- command.Run(ctx, command.Environment{
				Args: []string{"announce", "-"}, In: strings.NewReader(document),
				Out: &closing{reads: 1}, Err: &err, Network: network.Host(lan("1")),
			})
		}()

		select {
		case ended := <-code:
			if ended != command.Failed || !strings.Contains(err.String(), "saying what happens") {
				t.Errorf("ended with %d, saying %q", ended, err.String())
			}
		case <-time.After(time.Minute):
			t.Error("the command has not ended")
			stop()
			<-code
		}

		// The first service was said, and heard: a second after its
		// goodbye, it is known no more.
		time.Sleep(2 * time.Second)

		if left := watching.stands(); len(left) != 0 {
			t.Errorf("still announced: %+v", left)
		}
	})
}

// A document on standard input has an end the command does not wait for
// past a mebibyte.
func TestADocumentWithNoEnd(t *testing.T) {
	t.Parallel()

	var (
		network  mdnstest.Network
		out, err buffer
	)

	// Let through, it would announce for as long as it is let.
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()

	code := command.Run(ctx, command.Environment{
		Args: []string{"announce", "-"}, In: strings.NewReader(strings.Repeat(" ", 1<<20) + document),
		Out: &out, Err: &err, Network: network.Host(),
	})

	if code != command.Misused || !strings.Contains(err.String(), "over 1048576 bytes") {
		t.Errorf("ended with %d, saying %q", code, err.String())
	}
}
