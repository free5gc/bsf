package processor_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	bsfContext "github.com/free5gc/bsf/internal/context"
	"github.com/free5gc/bsf/internal/sbi/processor"
	"github.com/free5gc/openapi/models"
)

const (
	patchTestIpv4     = "10.60.0.1"
	patchTestIpDomain = "domain-1"
	patchTestIpv6     = "2001:db8:1::/64"
	patchTestBindings = "/pcfBindings/"
	queryIpv4         = "ipv4Addr="
	queryIpv6         = "ipv6Prefix="
)

func newPatchTestRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.PATCH("/pcfBindings/:bindingId", processor.UpdateIndPCFBinding)
	router.GET("/pcfBindings", processor.GetPCFBindings)
	return router
}

// newDualStackBinding registers a binding with an IPv4 address, its domain and an IPv6 prefix.
func newDualStackBinding(t *testing.T) string {
	t.Helper()
	bsfContext.InitBsfContext()
	bindingId := bsfContext.BsfSelf.CreatePcfBinding(&bsfContext.PcfBinding{
		Dnn:        "internet",
		Snssai:     &models.Snssai{Sst: 1, Sd: "010203"},
		Supi:       stringPtr("imsi-208930000000001"),
		Ipv4Addr:   stringPtr(patchTestIpv4),
		IpDomain:   stringPtr(patchTestIpDomain),
		Ipv6Prefix: stringPtr(patchTestIpv6),
		PcfFqdn:    stringPtr("pcf.free5gc.org"),
	})
	t.Cleanup(func() { bsfContext.BsfSelf.DeletePcfBinding(bindingId) })
	return bindingId
}

func patchBinding(t *testing.T, router *gin.Engine, bindingId, patch string) models.Bsf_Mgmt_PcfBinding {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPatch, patchTestBindings+bindingId,
		strings.NewReader(patch))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/merge-patch+json")
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var updated models.Bsf_Mgmt_PcfBinding
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &updated))
	return updated
}

func lookupBindingStatus(t *testing.T, router *gin.Engine, query string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "/pcfBindings?"+query, nil)
	require.NoError(t, err)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	return rr.Code
}

// TS 29.521 clause 4.2.5.2: an attribute left out of the patch is not changed.
func TestUpdatePCFBindingOmittedAddressUnchanged(t *testing.T) {
	router := newPatchTestRouter()
	bindingId := newDualStackBinding(t)

	updated := patchBinding(t, router, bindingId, `{"pcfDiamHost":"pcf.diameter.org"}`)

	assert.Equal(t, patchTestIpv4, updated.Ipv4Addr)
	assert.Equal(t, patchTestIpDomain, updated.IpDomain)
	assert.Equal(t, patchTestIpv6, updated.Ipv6Prefix)
	assert.Equal(t, http.StatusOK, lookupBindingStatus(t, router, queryIpv4+patchTestIpv4))
}

// TS 29.521 clause 4.2.5.2: the IPv4 address set to null is removed, with its domain; the IPv6
// prefix of a dual-stack PDU session is kept, and the released address no longer finds the binding.
func TestUpdatePCFBindingNullIpv4Removed(t *testing.T) {
	for name, patch := range map[string]string{
		"ipDomain removed too":  `{"ipv4Addr":null,"ipDomain":null}`,
		"ipDomain not included": `{"ipv4Addr": null}`,
	} {
		t.Run(name, func(t *testing.T) {
			router := newPatchTestRouter()
			bindingId := newDualStackBinding(t)

			updated := patchBinding(t, router, bindingId, patch)

			assert.Empty(t, updated.Ipv4Addr)
			assert.Empty(t, updated.IpDomain)
			assert.Equal(t, patchTestIpv6, updated.Ipv6Prefix)
			stored, exists := bsfContext.BsfSelf.PcfBindings[bindingId]
			require.True(t, exists)
			assert.Nil(t, stored.Ipv4Addr)
			assert.Nil(t, stored.IpDomain)
			assert.Equal(t, http.StatusNoContent, lookupBindingStatus(t, router, queryIpv4+patchTestIpv4))
			assert.Equal(t, http.StatusOK, lookupBindingStatus(t, router, queryIpv6+patchTestIpv6))
		})
	}
}

// TS 29.521 clause 4.2.5.2: the IPv6 prefix set to null is removed; the IPv4 address is kept.
func TestUpdatePCFBindingNullIpv6Removed(t *testing.T) {
	router := newPatchTestRouter()
	bindingId := newDualStackBinding(t)

	updated := patchBinding(t, router, bindingId, `{"ipv6Prefix":null}`)

	assert.Empty(t, updated.Ipv6Prefix)
	assert.Equal(t, patchTestIpv4, updated.Ipv4Addr)
	assert.Equal(t, patchTestIpDomain, updated.IpDomain)
	assert.Equal(t, http.StatusNoContent, lookupBindingStatus(t, router, queryIpv6+patchTestIpv6))
	assert.Equal(t, http.StatusOK, lookupBindingStatus(t, router, queryIpv4+patchTestIpv4))
}

// TS 29.521 clause 4.2.5.2: a changed IPv4 address replaces the previous one.
func TestUpdatePCFBindingIpv4Replaced(t *testing.T) {
	router := newPatchTestRouter()
	bindingId := newDualStackBinding(t)

	updated := patchBinding(t, router, bindingId, `{"ipv4Addr":"10.60.0.2"}`)

	assert.Equal(t, "10.60.0.2", updated.Ipv4Addr)
	assert.Equal(t, patchTestIpDomain, updated.IpDomain)
	assert.Equal(t, patchTestIpv6, updated.Ipv6Prefix)
	assert.Equal(t, http.StatusNoContent, lookupBindingStatus(t, router, queryIpv4+patchTestIpv4))
	assert.Equal(t, http.StatusOK, lookupBindingStatus(t, router, queryIpv4+"10.60.0.2"))
}

// TS 29.521 clause 4.2.5.2: the additional IPv6 prefixes set to null are all removed.
func TestUpdatePCFBindingNullAddIpv6PrefixesRemoved(t *testing.T) {
	router := newPatchTestRouter()
	bindingId := newDualStackBinding(t)
	patchBinding(t, router, bindingId, `{"addIpv6Prefixes":["2001:db8:2::/64"]}`)

	updated := patchBinding(t, router, bindingId, `{"addIpv6Prefixes":null}`)

	assert.Empty(t, updated.AddIpv6Prefixes)
	assert.Equal(t, patchTestIpv6, updated.Ipv6Prefix)
}

func TestUpdatePCFBindingMalformedPatch(t *testing.T) {
	router := newPatchTestRouter()
	bindingId := newDualStackBinding(t)

	for _, patch := range []string{``, `[]`, `{"ipv4Addr":`} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPatch, patchTestBindings+bindingId,
			strings.NewReader(patch))
		require.NoError(t, err)
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusBadRequest, rr.Code, patch)
	}
}
