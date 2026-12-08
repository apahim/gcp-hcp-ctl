package services

import (
	"context"
	"errors"
	"fmt"

	"github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/apierror"
	"google.golang.org/api/cloudbilling/v1"
	"google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/option"
)

type ReadinessCheck struct {
	Name   string               `json:"name"`
	Passed bool                 `json:"passed"`
	Detail string               `json:"detail"`
	Fix    string               `json:"fix,omitempty"`
	Error  *apierror.Diagnostic `json:"error,omitempty"`
	State  string               `json:"state,omitempty"`
	Status string               `json:"status"`
	cause  error
}

type ReadinessReport struct {
	ProjectID              string           `json:"projectId"`
	ProjectNumber          int64            `json:"projectNumber,omitempty"`
	Project                ReadinessCheck   `json:"project"`
	Billing                ReadinessCheck   `json:"billing"`
	Services               []ReadinessCheck `json:"services"`
	OptionalServices       []ReadinessCheck `json:"optionalServices,omitempty"`
	ServiceLookupSucceeded bool             `json:"serviceLookupSucceeded"`
}

func readinessCheck(name, detail string, err error) ReadinessCheck {
	check := ReadinessCheck{Name: name, Detail: detail, Passed: err == nil, cause: err}
	check.Status = "OK"
	if err != nil {
		check.Status = "FAIL"
		check.Detail = err.Error()
		check.Error = apierror.From(err)
	}
	return check
}

func (r *ReadinessReport) Err() error {
	var failures []error
	for _, check := range append([]ReadinessCheck{r.Project, r.Billing}, r.Services...) {
		if check.Passed {
			continue
		}
		if check.cause != nil {
			failures = append(failures, check.cause)
		} else {
			detail := check.Detail
			if check.Fix != "" {
				detail += "\n  Run: " + check.Fix
			}
			failures = append(failures, errors.New(detail))
		}
	}
	return errors.Join(failures...)
}

func (r *ReadinessReport) ServicesFix() string {
	var names []string
	for _, check := range r.Services {
		if !check.Passed && check.Fix != "" {
			names = append(names, check.Name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return enableCommand(r.ProjectID, names)
}

// CheckReadinessReport runs independent read-only checks without stopping at a failure.
func (c *Client) CheckReadinessReport(ctx context.Context, opts ...option.ClientOption) (*ReadinessReport, error) {
	opts = append(opts, option.WithScopes(cloudresourcemanager.CloudPlatformScope))
	crm, err := cloudresourcemanager.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("creating project reader: %w", err)
	}
	billing, err := cloudbilling.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("creating billing reader: %w", err)
	}
	report := &ReadinessReport{ProjectID: c.projectID}
	project, err := crm.Projects.Get(c.projectID).Context(ctx).Do()
	switch {
	case err != nil:
		report.Project = readinessCheck("Project status", "", apierror.Wrap("cannot verify project status", err))
		report.Project.Status = "WARN"
	case project.LifecycleState != "ACTIVE":
		report.Project = readinessCheck("Project status", "", fmt.Errorf("project is not ACTIVE (state %q)", project.LifecycleState))
	default:
		report.ProjectNumber = project.ProjectNumber
		report.Project = readinessCheck("Project status", fmt.Sprintf("project number %d, state ACTIVE", project.ProjectNumber), nil)
	}
	if project != nil {
		report.Project.State = project.LifecycleState
	}
	info, err := billing.Projects.GetBillingInfo("projects/" + c.projectID).Context(ctx).Do()
	switch {
	case err != nil:
		report.Billing = readinessCheck("Billing", "", apierror.Wrap("cannot verify project billing", err))
		report.Billing.Status = "WARN"
	case !info.BillingEnabled:
		report.Billing = readinessCheck("Billing", "", errors.New("billing is not enabled on the project; ask your billing administrator to enable billing"))
	default:
		report.Billing = readinessCheck("Billing", "billing is enabled", nil)
	}
	checks, err := c.checkServices(ctx, append(append([]string{}, RequiredServices...), "storage.googleapis.com"))
	report.ServiceLookupSucceeded = err == nil
	if err != nil {
		for _, name := range RequiredServices {
			check := readinessCheck(name, "", err)
			check.Status = "SKIP"
			check.Detail = name + " state not verified: " + err.Error()
			report.Services = append(report.Services, check)
		}
		report.OptionalServices = []ReadinessCheck{{Name: "storage.googleapis.com", Status: "SKIP", Detail: "storage.googleapis.com state not verified (optional)", Error: apierror.From(err)}}
	} else {
		report.Services = checks[:len(RequiredServices)]
		optional := checks[len(RequiredServices)]
		optional.Fix = ""
		switch optional.State {
		case stateEnabled:
			optional.Detail += " (optional)"
		case "DISABLED":
			optional.Status = "INFO"
			optional.Detail += " (optional; used by the internal image registry)"
		}
		report.OptionalServices = []ReadinessCheck{optional}
	}
	return report, nil
}

// CheckReadiness checks project status, billing and required APIs without writes.
func (c *Client) CheckReadiness(ctx context.Context, opts ...option.ClientOption) error {
	report, err := c.CheckReadinessReport(ctx, opts...)
	if err != nil {
		return err
	}
	return report.Err()
}
