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

// TestWriteReceiptUnwritablePath checks an --output-file that cannot be
// written produces an actionable error.
func TestWriteReceiptUnwritablePath(t *testing.T) {
	o := &CreateOptions{OutputFile: t.TempDir() + "/missing-dir/receipt.json"}
	err := o.writeReceipt(&cobra.Command{}, &Receipt{})
	if err == nil || !strings.Contains(err.Error(), "cannot write receipt file") {
		t.Fatalf("error = %v, want cannot write receipt file", err)
	}
}
