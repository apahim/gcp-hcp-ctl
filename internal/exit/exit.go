// Package exit carries a process exit code through a command error. Commands
// that need exit codes distinct from the default error exit (for example to
// let scripts separate "findings" from "failure") wrap their result; the
// entrypoint unwraps it and exits with the carried code. Every other error
// keeps the default exit code.
package exit

import "fmt"

// Error is an error carrying a process exit code.
type Error struct {
	// Code is the process exit code to use.
	Code int
	// Err is the underlying cause; it may be nil for pure status results.
	Err error
}

// Error implements the error interface. The underlying cause's message is
// preserved so the command's error reporting stays unchanged.
func (e *Error) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

// Unwrap exposes the underlying cause for errors.Is/errors.As.
func (e *Error) Unwrap() error {
	return e.Err
}
