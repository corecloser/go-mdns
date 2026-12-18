// The mdns command announces services on the local network for programs
// that cannot speak Multicast DNS themselves, and looks for services by
// hand. Run it with no argument for how.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"go.farcloser.world/mdns/internal/command"
)

func main() {
	// A standard output no one reads is an error of the write, which the
	// command ends on with its goodbyes said, and not a signal that ends
	// the process with none.
	signal.Ignore(syscall.SIGPIPE)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	// Told once, the command stops; told again while it does, it ends
	// as a process that was never told how to stop does.
	go func() {
		<-ctx.Done()
		stop()
	}()

	code := command.Run(ctx, command.Environment{
		Args: os.Args[1:], In: os.Stdin, Out: os.Stdout, Err: os.Stderr,
	})

	stop()
	os.Exit(code)
}
