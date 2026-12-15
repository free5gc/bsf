package processor_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	bsfContext "github.com/free5gc/bsf/internal/context"
	"github.com/free5gc/bsf/internal/sbi/processor"
	"github.com/free5gc/openapi/models"
)

func TestDiscoveryRefreshesPCFBinding(t *testing.T) {
	old := bsfContext.BsfSelf
	t.Cleanup(func() { bsfContext.BsfSelf = old })
	ctx := &bsfContext.BSFContext{
		PcfBindings:       make(map[string]*bsfContext.PcfBinding),
		MaxInactiveTime:   time.Hour,
		DefaultBindingTTL: 24 * time.Hour,
	}
	bsfContext.BsfSelf = ctx
	const path = "/nbsf-management/v1/pcfBindings"
	router := gin.New()
	router.GET(path, processor.GetPCFBindings)
	router.POST(path, processor.CreatePCFBinding)
	stale := time.Now().Add(-2 * time.Hour)
	add := func(ip string) string {
		binding := &bsfContext.PcfBinding{Dnn: "internet", Ipv4Addr: &ip, Snssai: &models.Snssai{Sst: 1}}
		id := ctx.CreatePcfBinding(binding)
		binding.LastAccessTime = stale
		return id
	}
	id := add("192.0.2.1")
	other := add("192.0.2.2")

	// A duplicate registration is not a successful discovery.
	body := strings.NewReader(`{"dnn":"internet","ipv4Addr":"192.0.2.1","snssai":{"sst":1}}`)
	duplicate := httptest.NewRecorder()
	router.ServeHTTP(duplicate, httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, body))
	require.Equal(t, http.StatusForbidden, duplicate.Code)
	require.Equal(t, stale, ctx.PcfBindings[id].LastAccessTime)

	discover := func(ip string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path+"?ipv4Addr="+ip, nil))
		return rr
	}
	// Multiple candidates can match the same discovery. Refresh only the one returned.
	second := add("192.0.2.1")
	expires := map[string]time.Time{id: *ctx.PcfBindings[id].ExpiryTime, second: *ctx.PcfBindings[second].ExpiryTime}
	before := time.Now()
	rr := discover("192.0.2.1")
	require.Equal(t, http.StatusOK, rr.Code)
	returned := rr.Header().Get("X-BSF-Binding-ID")
	require.Contains(t, []string{id, second}, returned)
	notReturned := second
	if returned == second {
		notReturned = id
	}
	require.False(t, ctx.PcfBindings[returned].LastAccessTime.Before(before))
	require.Equal(t, stale, ctx.PcfBindings[notReturned].LastAccessTime)
	require.Equal(t, expires[returned], *ctx.PcfBindings[returned].ExpiryTime)
	require.Equal(t, stale, ctx.PcfBindings[other].LastAccessTime)

	ctx.CleanupExpiredBindings()
	require.NotContains(t, ctx.PcfBindings, notReturned)
	require.Contains(t, ctx.PcfBindings, returned)
	require.Equal(t, http.StatusOK, discover("192.0.2.1").Code)
	require.Equal(t, http.StatusNoContent, discover("192.0.2.2").Code)
}
