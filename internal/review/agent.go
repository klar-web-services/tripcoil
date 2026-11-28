package review

import (
	"context"

	"github.com/klar-web-services/tripcoil/internal/problem"
)

// Agent runs the agent CLI in its sandbox.
type Agent interface {
	// Start prepares the sandbox for the questions of one review of the run folder. A session that
	// is returned is to be closed, also beside an error.
	Start(ctx context.Context, runDir string) (Session, error)
}

type Session interface {
	// Ask runs the CLI on one prompt, in a fresh context, and returns the answer the schema shapes.
	Ask(name, prompt string, schema []byte) ([]byte, error)
	// Version names the CLI and its version.
	Version() string
	// Close ends the sandbox and returns what went wrong beside the answers.
	Close() []problem.Problem
}

type Output struct {
	Data     []byte
	Entries  []byte
	CLI      string
	Warnings []problem.Problem
}

type Failure struct {
	Code    string
	Message string
}

func (f *Failure) Error() string { return f.Message }
