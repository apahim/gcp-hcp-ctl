package network

import (
	"context"
	"fmt"

	"google.golang.org/api/compute/v1"
)

type networkReader interface {
	GetNetwork(context.Context, string) (*compute.Network, error)
	GetSubnet(context.Context, string) (*compute.Subnetwork, error)
}

// Verify checks that the existing subnet belongs to the VPC and enables Private Google Access.
func Verify(ctx context.Context, cloud networkReader, networkName, subnetName string) error {
	network, err := cloud.GetNetwork(ctx, networkName)
	if err != nil {
		return fmt.Errorf("reading network %s: %w", networkName, err)
	}
	subnet, err := cloud.GetSubnet(ctx, subnetName)
	if err != nil {
		return fmt.Errorf("reading subnet %s: %w", subnetName, err)
	}
	if network == nil || network.SelfLink == "" || subnet == nil {
		return fmt.Errorf("cannot verify network/subnet: incomplete Compute API response")
	}
	if subnet.Network != network.SelfLink {
		return fmt.Errorf("subnet %s does not belong to network %s", subnetName, networkName)
	}
	if !subnet.PrivateIpGoogleAccess {
		return fmt.Errorf("subnet %s does not have Private Google Access enabled", subnetName)
	}
	return nil
}
