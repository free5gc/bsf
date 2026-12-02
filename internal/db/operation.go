package db

import (
	"context"
	"errors"
	"time"

	"github.com/free5gc/openapi/models"
)

var (
	ErrNotFound      = errors.New("PCF binding not found")
	ErrAlreadyExists = errors.New("PCF binding already exists")
)

type PcfBinding struct {
	BindingId          string                                `json:"_id,omitempty"`
	Supi               *string                               `json:"supi,omitempty"`
	Gpsi               *string                               `json:"gpsi,omitempty"`
	Ipv4Addr           *string                               `json:"ipv4_addr,omitempty"`
	Ipv6Prefix         *string                               `json:"ipv6_prefix,omitempty"`
	AddIpv6Prefixes    []string                              `json:"add_ipv6_prefixes,omitempty"`
	IpDomain           *string                               `json:"ip_domain,omitempty"`
	MacAddr48          *string                               `json:"mac_addr48,omitempty"`
	AddMacAddrs        []string                              `json:"add_mac_addrs,omitempty"`
	Dnn                string                                `json:"dnn"`
	PcfFqdn            *string                               `json:"pcf_fqdn,omitempty"`
	PcfIpEndPoints     []models.Nrf_NFMgmt_IpEndPoint        `json:"pcf_ip_endpoints,omitempty"`
	PcfDiamHost        *string                               `json:"pcf_diam_host,omitempty"`
	PcfDiamRealm       *string                               `json:"pcf_diam_realm,omitempty"`
	PcfSmFqdn          *string                               `json:"pcf_sm_fqdn,omitempty"`
	PcfSmIpEndPoints   []models.Nrf_NFMgmt_IpEndPoint        `json:"pcf_sm_ip_endpoints,omitempty"`
	Snssai             *models.Snssai                        `json:"snssai,omitempty"`
	SuppFeat           *string                               `json:"supp_feat,omitempty"`
	PcfId              *string                               `json:"pcf_id,omitempty"`
	PcfSetId           *string                               `json:"pcf_set_id,omitempty"`
	RecoveryTime       *time.Time                            `json:"recovery_time,omitempty"`
	ParaCom            *models.Bsf_Mgmt_ParameterCombination `json:"para_com,omitempty"`
	BindLevel          *models.Bsf_Mgmt_BindingLevel         `json:"bind_level,omitempty"`
	Ipv4FrameRouteList []string                              `json:"ipv4_frame_route_list,omitempty"`
	Ipv6FrameRouteList []string                              `json:"ipv6_frame_route_list,omitempty"`

	// Lifecycle management fields
	CreatedTime    time.Time  `json:"created_time"`
	LastAccessTime time.Time  `json:"last_access_time"`
	ExpiryTime     *time.Time `json:"expiry_time,omitempty"`
	IsActive       bool       `json:"is_active"`
}

type PcfBindingQuery struct {
	Supi, Gpsi, Dnn, Ipv4Addr, Ipv6Prefix, MacAddr48, IpDomain string
	Snssai                                                     *models.Snssai
}

type BsfDbOperation interface {
	CreatePcfBinding(ctx context.Context, binding *PcfBinding) error
	GetPcfBinding(ctx context.Context, bindingID string) (*PcfBinding, error)
	UpdatePcfBinding(ctx context.Context, before, after *PcfBinding) error
	TouchPcfBinding(ctx context.Context, bindingID string, at time.Time) error
	DeletePcfBinding(ctx context.Context, bindingID string) error
	ListPcfBindings(ctx context.Context, query PcfBindingQuery) ([]*PcfBinding, error)
	Close(context.Context) error
}
