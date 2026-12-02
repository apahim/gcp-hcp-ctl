package iam

import (
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"github.com/spf13/cobra"
)

// quietLogger drops receipt log output.
func quietLogger() logr.Logger {
	return logr.FromSlogHandler(slog.NewTextHandler(io.Discard, nil))
}

// TestReceiptFlushPropagatesWriteError checks a receipt-write failure is
// returned to the caller — the receipt is the durable record of what a run
// did, so the command must fail rather than let a script read a missing or
// stale file — and that flush stays write-once.
func TestReceiptFlushPropagatesWriteError(t *testing.T) {
	receipt := &Receipt{}

	err := receipt.flush(ReceiptComplete, func(*Receipt) error { return errors.New("disk full") }, quietLogger())
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("error = %v, want the write failure", err)
	}
	if receipt.Status != ReceiptComplete {
		t.Fatalf("status = %q, want stamped before the write attempt", receipt.Status)
	}

	// The receipt is emitted exactly once: a later flush neither writes
	// again nor fails the run a second time.
	err = receipt.flush(ReceiptPartial, func(*Receipt) error { return errors.New("second write") }, quietLogger())
	if err != nil {
		t.Fatalf("second flush error = %v, want write-once no-op", err)
	}
	if receipt.Status != ReceiptComplete {
		t.Fatalf("status = %q, want unchanged by the second flush", receipt.Status)
	}
}

// TestReceiptWriteErrorPreservedAcrossFlushes checks the recorded write
// failure survives write-once no-op flushes and stays readable through
// WriteError — the property the interrupt path relies on: a handler flush
// whose write fails must still fail the main flow's exit, even though the
// main flow's own flush is a no-op.
func TestReceiptWriteErrorPreservedAcrossFlushes(t *testing.T) {
	receipt := &Receipt{}

	if err := receipt.flush(ReceiptPartial, func(*Receipt) error { return errors.New("disk full") }, quietLogger()); err == nil {
		t.Fatal("first flush error = nil, want the write failure")
	}

	// A later no-op flush returns nil but must not clear the record.
	if err := receipt.flush(ReceiptComplete, func(*Receipt) error { return nil }, quietLogger()); err != nil {
		t.Fatalf("second flush error = %v, want write-once no-op", err)
	}
	if err := receipt.WriteError(); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("WriteError = %v, want the preserved write failure", err)
	}

	// A receipt that wrote successfully reports no error.
	clean := &Receipt{}
	if err := clean.flush(ReceiptComplete, func(*Receipt) error { return nil }, quietLogger()); err != nil {
		t.Fatalf("clean flush error = %v", err)
	}
	if err := clean.WriteError(); err != nil {
		t.Fatalf("WriteError = %v, want nil after a successful write", err)
	}
}

// TestWriteReceiptUnwritablePath checks an --output-file that cannot be
// written produces an actionable error.
func TestWriteReceiptUnwritablePath(t *testing.T) {
	o := &CreateOptions{OutputFile: t.TempDir() + "/missing-dir/receipt.json"}
	err := o.writeReceipt(&cobra.Command{}, &Receipt{})
	if err == nil || !strings.Contains(err.Error(), "cannot write receipt file") {
		t.Fatalf("error = %v, want cannot write receipt file", err)
	}
}
