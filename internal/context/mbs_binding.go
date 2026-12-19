package context

import (
	"reflect"

	"github.com/free5gc/openapi/models"
)

func mbsSessionIdEquals(id1, id2 *models.MbsSessionId) bool {
	// TMGI and SSM are pointers in the generated model. Compare their values.
	return reflect.DeepEqual(id1, id2)
}

// PatchPcfMbsBinding replaces fields on a private copy. Readers, including
// duplicate registrations, can safely serialize the previous version.
func (c *BSFContext) PatchPcfMbsBinding(
	id string, patch *models.Bsf_Mgmt_PcfMbsBindingPatch,
) (*PcfMbsBinding, bool) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	current, ok := c.PcfMbsBindings[id]
	if !ok {
		return nil, false
	}
	next := *current
	if patch.PcfFqdn != "" {
		next.PcfFqdn = &patch.PcfFqdn
	}
	if patch.PcfIpEndPoints != nil {
		next.PcfIpEndPoints = patch.PcfIpEndPoints
	}
	if patch.PcfId != "" {
		next.PcfId = &patch.PcfId
	}
	c.PcfMbsBindings[id] = &next
	return &next, true
}
