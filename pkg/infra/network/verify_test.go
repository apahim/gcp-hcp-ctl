package network

import (
	"context"
	"errors"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"
)

type fakeNetworkReader struct {
	network    *compute.Network
	subnet     *compute.Subnetwork
	networkErr error
	subnetErr  error
}

func (f fakeNetworkReader) GetNetwork(context.Context, string) (*compute.Network, error) {
	return f.network, f.networkErr
}

func (f fakeNetworkReader) GetSubnet(context.Context, string) (*compute.Subnetwork, error) {
	return f.subnet, f.subnetErr
}

func TestVerify(t *testing.T) {
	for _, tc := range []struct {
		name, wantErr string
		mutate        func(*fakeNetworkReader)
	}{
		{name: "customer network and subnet match"},
		{name: "missing network", mutate: func(c *fakeNetworkReader) { c.networkErr = errors.New("not found") }, wantErr: "reading network customer-vpc"},
		{name: "unreadable subnet", mutate: func(c *fakeNetworkReader) { c.subnetErr = errors.New("permission denied") }, wantErr: "permission denied"},
		{name: "subnet in another VPC", mutate: func(c *fakeNetworkReader) { c.subnet.Network = "another-vpc" }, wantErr: "does not belong"},
		{name: "Private Google Access disabled", mutate: func(c *fakeNetworkReader) { c.subnet.PrivateIpGoogleAccess = false }, wantErr: "Private Google Access"},
		{name: "incomplete response", mutate: func(c *fakeNetworkReader) { c.network.SelfLink = "" }, wantErr: "incomplete Compute API response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cloud := &fakeNetworkReader{
				network: &compute.Network{SelfLink: "https://www.googleapis.com/compute/v1/projects/test-project/global/networks/customer-vpc"},
				subnet: &compute.Subnetwork{
					Network:               "https://www.googleapis.com/compute/v1/projects/test-project/global/networks/customer-vpc",
					PrivateIpGoogleAccess: true,
				},
			}
			if tc.mutate != nil {
				tc.mutate(cloud)
			}
			err := Verify(t.Context(), cloud, "customer-vpc", "customer-subnet")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}
