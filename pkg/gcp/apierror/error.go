package apierror

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"google.golang.org/api/googleapi"
)

// Diagnostic retains Google's error details separately from terminal output.
type Diagnostic struct {
	Code     int                   `json:"code"`
	Message  string                `json:"message"`
	Details  []interface{}         `json:"details,omitempty"`
	Errors   []googleapi.ErrorItem `json:"errors,omitempty"`
	Reason   string                `json:"reason,omitempty"`
	Service  string                `json:"service,omitempty"`
	Consumer string                `json:"consumer,omitempty"`
	Fix      string                `json:"fix,omitempty"`
}

var (
	servicePattern = regexp.MustCompile(`^[a-z][a-z0-9-]*\.googleapis\.com$`)
	projectPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
)

// From extracts a diagnostic without inferring a cause from the HTTP status.
func From(err error) *Diagnostic {
	var apiErr *googleapi.Error
	if !errors.As(err, &apiErr) {
		return nil
	}
	d := &Diagnostic{Code: apiErr.Code, Message: apiErr.Message, Details: apiErr.Details, Errors: apiErr.Errors}
	for _, detail := range apiErr.Details {
		info, ok := detail.(map[string]interface{})
		if !ok || info["@type"] != "type.googleapis.com/google.rpc.ErrorInfo" {
			continue
		}
		d.Reason, _ = info["reason"].(string)
		metadata, _ := info["metadata"].(map[string]interface{})
		d.Service, _ = metadata["service"].(string)
		d.Consumer, _ = metadata["consumer"].(string)
		break
	}
	project, ok := strings.CutPrefix(d.Consumer, "projects/")
	if d.Reason == "SERVICE_DISABLED" && ok && projectPattern.MatchString(project) && servicePattern.MatchString(d.Service) {
		d.Fix = fmt.Sprintf("gcloud services enable %s --project %s", d.Service, project)
	}
	return d
}

type requestError struct {
	action string
	cause  error
	detail *Diagnostic
}

// Wrap keeps the original error available for structured reporting and errors.As.
func Wrap(action string, err error) error {
	if d := From(err); d != nil {
		return &requestError{action: action, cause: err, detail: d}
	}
	return fmt.Errorf("%s: %w", action, err)
}

func (e *requestError) Error() string {
	d := e.detail
	message := strings.Join(strings.Fields(d.Message), " ")
	switch {
	case d.Reason == "SERVICE_DISABLED" && d.Service != "":
		message = fmt.Sprintf("%s is disabled", d.Service)
		if d.Consumer != "" {
			message += " for " + d.Consumer
		}
	case d.Code == http.StatusForbidden && d.Reason == "":
		message = "permission denied: " + message
	}
	if message == "" {
		message = http.StatusText(d.Code)
	}
	result := fmt.Sprintf("%s: %s (HTTP %d)", e.action, message, d.Code)
	if d.Fix != "" {
		result += "\n\nIf you have permission, you can enable it with:\n\n    " + d.Fix
	}
	return result
}

func (e *requestError) Unwrap() error { return e.cause }
