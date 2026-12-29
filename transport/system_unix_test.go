//go:build linux || darwin

package transport_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"go.farcloser.world/mdns/internal/hosttest"
	"go.farcloser.world/mdns/transport"
)

// held names, in the environment, the program that the test of a
// program held runs: the tests' own, which then runs none of them,
// watches the host's links and says each event on a line.
const held = "GO_MDNS_TEST_HELD"

func TestMain(m *testing.M) {
	if os.Getenv(held) != "" {
		os.Exit(watching())
	}

	m.Run()
}

// watching is that program. It ends when the one that began it does,
// which closes what it reads.
func watching() int {
	ctx, stop := context.WithCancel(context.Background())

	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)

		stop()
	}()

	// It says, too, each time it was kept from running for a second or
	// more: what stops it is not all that does, on a host with much to do.
	go func() {
		last := time.Now()

		for range time.Tick(100 * time.Millisecond) {
			if away := time.Since(last); away >= time.Second {
				_, _ = fmt.Fprintln(os.Stdout, "away", away.Milliseconds())
			}

			last = time.Now()
		}
	}()

	err := transport.System().Watch(ctx, func(event transport.Event) {
		index, family := 0, transport.Family(0)
		if event.Link != nil {
			index, family = event.Link.Interface().Index, event.Link.Family()
		}

		_, _ = fmt.Fprintln(os.Stdout, event.Change, index, family)
	})
	if errors.Is(err, context.Canceled) {
		return 0
	}

	_, _ = fmt.Fprintln(os.Stderr, "watching the host's links:", err)

	return 1
}

// telling is what the program said on one line: what happened, and to
// which link; or how long it was kept from running.
type telling struct {
	change transport.Change
	link   where
	away   time.Duration
}

// hold stops the program for a time, and lets it go on.
func hold(t *testing.T, program *os.Process, during time.Duration) {
	t.Helper()

	if err := program.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}

	time.Sleep(during)

	if err := program.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
}

// A program held for more than six seconds cannot tell that from a host
// that slept, and is told every link down, and up as new: what it heard
// may be of another network. One held for less is told nothing.
func TestAProgramHeldIsToldEveryLinkAnew(t *testing.T) {
	t.Parallel()

	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	ctx, stop := context.WithCancel(context.WithoutCancel(t.Context()))

	program := exec.CommandContext(ctx, binary)

	program.Env = append(os.Environ(), held+"=1")
	program.Stderr = os.Stderr
	// A group of its own: were the test to die while the program is
	// stopped, the system hangs up a group that is left with no parent.
	program.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	// Kept open: the program ends when it closes.
	if _, err = program.StdinPipe(); err != nil {
		t.Fatal(err)
	}

	said, err := program.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err = program.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		stop()

		_ = program.Wait()
	})

	told := make(chan telling, 256)

	go func() {
		defer close(told)

		for lines := bufio.NewScanner(said); lines.Scan(); {
			var (
				event telling
				away  int64
			)

			if _, err := fmt.Sscanf(lines.Text(), "away %d", &away); err == nil {
				told <- telling{away: time.Duration(away) * time.Millisecond}

				continue
			}

			if _, err := fmt.Sscan(lines.Text(), &event.change, &event.link.index, &event.link.family); err != nil {
				continue
			}

			told <- event
		}
	}()

	// The host's links, until the program says that is all of them.
	links := map[where]bool{}

	for settled := false; !settled; {
		select {
		case event, more := <-told:
			switch {
			case !more:
				t.Fatal("the program ended before it said that was all the host's links")
			case event.change == transport.Up:
				links[event.link] = true
			case event.change == transport.Settled:
				settled = true
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the program never said that was all the host's links")
		}
	}

	if len(links) == 0 {
		hosttest.Unablef(t, "the host has no interface that carries multicast")
	}

	// Held for less: the time of a look after it, and more.
	hold(t, program.Process, 2*time.Second)

	var (
		away  time.Duration
		early []telling
	)

	for over := time.After(3 * time.Second); over != nil; {
		select {
		case event := <-told:
			away += event.away

			// A link the host gained since is told up whatever the hold.
			if (event.change == transport.Up || event.change == transport.Down) && links[event.link] {
				early = append(early, event)
			}
		case <-over:
			over = nil
		}
	}

	// The program was held for as long as it says, and not for as long
	// as was asked: a host that stalls makes it more, and with a look
	// two seconds before, past three is too near six to tell from it.
	switch {
	case away == 0 || away > 3*time.Second:
		t.Logf("held two seconds, the program was kept from running for %s: what it told is not judged", away)
	case len(early) > 0:
		t.Errorf("held two seconds, kept from running for %s, and told links down or up: %+v", away, early)
	}

	hold(t, program.Process, 9*time.Second)

	down, up := map[where]bool{}, map[where]bool{}

	for over := time.After(5 * time.Second); over != nil && len(up) < len(links); {
		select {
		case event := <-told:
			switch {
			case !links[event.link]:
				// A link the host gained since: the program is held to
				// those it had told of.
			case event.change == transport.Down:
				down[event.link] = true
			case event.change == transport.Up && !down[event.link]:
				t.Errorf("held nine seconds, and told up a link that was not told down: %+v", event.link)
			case event.change == transport.Up:
				up[event.link] = true
			}
		case <-over:
			over = nil
		}
	}

	for link := range links {
		if !down[link] || !up[link] {
			t.Errorf("held nine seconds, the link %+v: told down %t, told up %t", link, down[link], up[link])
		}
	}
}
