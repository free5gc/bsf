package mongodb

import (
	"time"

	"github.com/free5gc/openapi/models"
)

type bindingRecord struct {
	BindingId          string                                `bson:"_id,omitempty"`
	Supi               *string                               `bson:"supi,omitempty"`
	Gpsi               *string                               `bson:"gpsi,omitempty"`
	Ipv4Addr           *string                               `bson:"ipv4_addr,omitempty"`
	Ipv6Prefix         *string                               `bson:"ipv6_prefix,omitempty"`
	AddIpv6Prefixes    []string                              `bson:"add_ipv6_prefixes,omitempty"`
	IpDomain           *string                               `bson:"ip_domain,omitempty"`
	MacAddr48          *string                               `bson:"mac_addr48,omitempty"`
	AddMacAddrs        []string                              `bson:"add_mac_addrs,omitempty"`
	Dnn                string                                `bson:"dnn"`
	PcfFqdn            *string                               `bson:"pcf_fqdn,omitempty"`
	PcfIpEndPoints     []models.Nrf_NFMgmt_IpEndPoint        `bson:"pcf_ip_endpoints,omitempty"`
	PcfDiamHost        *string                               `bson:"pcf_diam_host,omitempty"`
	PcfDiamRealm       *string                               `bson:"pcf_diam_realm,omitempty"`
	PcfSmFqdn          *string                               `bson:"pcf_sm_fqdn,omitempty"`
	PcfSmIpEndPoints   []models.Nrf_NFMgmt_IpEndPoint        `bson:"pcf_sm_ip_endpoints,omitempty"`
	Snssai             *models.Snssai                        `bson:"snssai,omitempty"`
	SuppFeat           *string                               `bson:"supp_feat,omitempty"`
	PcfId              *string                               `bson:"pcf_id,omitempty"`
	PcfSetId           *string                               `bson:"pcf_set_id,omitempty"`
	RecoveryTime       *time.Time                            `bson:"recovery_time,omitempty"`
	ParaCom            *models.Bsf_Mgmt_ParameterCombination `bson:"para_com,omitempty"`
	BindLevel          *models.Bsf_Mgmt_BindingLevel         `bson:"bind_level,omitempty"`
	Ipv4FrameRouteList []string                              `bson:"ipv4_frame_route_list,omitempty"`
	Ipv6FrameRouteList []string                              `bson:"ipv6_frame_route_list,omitempty"`

	// Lifecycle management fields
	CreatedTime    time.Time  `bson:"created_time"`
	LastAccessTime time.Time  `bson:"last_access_time"`
	ExpiryTime     *time.Time `bson:"expiry_time,omitempty"`
	IsActive       bool       `bson:"is_active"`
}
