package processor

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	bsfContext "github.com/free5gc/bsf/internal/context"
	"github.com/free5gc/bsf/internal/metrics/business"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/metrics/utils"
)

func createMbsPatchTarget(t *testing.T, recoveryTime *time.Time) string {
	t.Helper()
	level := models.Bsf_Mgmt_BindingLevel("NF_INSTANCE")
	id := bsfContext.BsfSelf.CreatePcfMbsBinding(&bsfContext.PcfMbsBinding{
		MbsSessionId: &models.MbsSessionId{Tmgi: &models.Tmgi{
			MbsServiceId: "000001",
			PlmnId:       &models.PlmnId{Mcc: "001", Mnc: "01"},
		}},
		BindLevel:    &level,
		RecoveryTime: recoveryTime,
	})
	t.Cleanup(func() { bsfContext.BsfSelf.DeletePcfMbsBinding(id) })
	return id
}

func patchMbsBinding(t *testing.T, id string, handler gin.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	router := gin.New()
	router.PATCH("/pcf-mbs-bindings/:bindingId", handler)
	body := strings.NewReader(`{"pcfFqdn":"new.example.org"}`)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/pcf-mbs-bindings/"+id, body)
	req.Header.Set("Content-Type", "application/merge-patch+json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestMbsPatchDeletedBeforeWrite(t *testing.T) {
	events := prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: business.PCF_BINDING_EVENT_COUNTER_NAME},
		[]string{business.BINDING_TYPE_LABEL, business.BINDING_EVENT_LABEL, business.BINDING_RESULT_LABEL},
	)
	countEvent := func(bindingType, event, result string) {
		events.WithLabelValues(bindingType, event, result).Inc()
	}

	ctx := bsfContext.BsfSelf
	id := createMbsPatchTarget(t, nil)
	rec := patchMbsBinding(t, id, func(c *gin.Context) {
		modifyIndPCFMbsBinding(c, func(key string, binding *bsfContext.PcfMbsBinding) bool {
			require.Equal(t, id, key)
			require.Equal(t, "new.example.org", *binding.PcfFqdn)
			require.True(t, ctx.DeletePcfMbsBinding(key))
			return ctx.UpdatePcfMbsBinding(key, binding)
		}, countEvent)
	})
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.JSONEq(t, `{"status":404,"cause":"RESOURCE_NOT_FOUND"}`, rec.Body.String())
	_, exists := ctx.GetPcfMbsBinding(id)
	require.False(t, exists)

	for result, want := range map[string]float64{business.RESULT_FAILURE_VALUE: 1, business.RESULT_SUCCESS_VALUE: 0} {
		got, err := utils.GetCounterVecValue(business.PCF_BINDING_EVENT_COUNTER_NAME, events, prometheus.Labels{
			business.BINDING_TYPE_LABEL:   business.PCF_MBS_BINDING_TYPE_VALUE,
			business.BINDING_EVENT_LABEL:  business.BINDING_EVENT_UPDATE_VALUE,
			business.BINDING_RESULT_LABEL: result,
		})
		require.NoError(t, err)
		require.Equal(t, want, got, result)
	}
}

func TestMbsPatchDeletedAfterWrite(t *testing.T) {
	ctx := bsfContext.BsfSelf
	id := createMbsPatchTarget(t, nil)
	var results []string
	countEvent := func(bindingType, event, result string) {
		require.Equal(t, business.PCF_MBS_BINDING_TYPE_VALUE, bindingType)
		require.Equal(t, business.BINDING_EVENT_UPDATE_VALUE, event)
		results = append(results, result)
	}

	rec := patchMbsBinding(t, id, func(c *gin.Context) {
		modifyIndPCFMbsBinding(c, func(key string, binding *bsfContext.PcfMbsBinding) bool {
			updated := ctx.UpdatePcfMbsBinding(key, binding)
			require.True(t, updated)
			require.True(t, ctx.DeletePcfMbsBinding(key))
			return updated
		}, countEvent)
	})

	_, exists := ctx.GetPcfMbsBinding(id)
	require.False(t, exists)
	require.Equal(t, []string{business.RESULT_SUCCESS_VALUE}, results)
	requireMbsPatchResponse(t, rec)
}

func TestMbsPatchMissingAtLookup(t *testing.T) {
	rec := patchMbsBinding(t, "missing", ModifyIndPCFMbsBinding)
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.JSONEq(t, `{"status":404,"cause":"RESOURCE_NOT_FOUND"}`, rec.Body.String())
}

func TestMbsPatchStored(t *testing.T) {
	ctx := bsfContext.BsfSelf
	timestamp := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	for _, recoveryTime := range []*time.Time{nil, &timestamp} {
		id := createMbsPatchTarget(t, recoveryTime)
		rec := patchMbsBinding(t, id, ModifyIndPCFMbsBinding)
		stored, exists := ctx.GetPcfMbsBinding(id)
		require.True(t, exists)
		require.Equal(t, "new.example.org", *stored.PcfFqdn)
		if recoveryTime == nil {
			require.Nil(t, stored.RecoveryTime)
		} else {
			require.NotNil(t, stored.RecoveryTime)
			require.Equal(t, "2026-01-02T03:04:05Z", stored.RecoveryTime.Format(time.RFC3339Nano))
		}
		require.Equal(t, "000001", stored.MbsSessionId.Tmgi.MbsServiceId)
		require.Equal(t, models.Bsf_Mgmt_BindingLevel("NF_INSTANCE"), *stored.BindLevel)
		requireMbsPatchResponse(t, rec)
	}
}

func requireMbsPatchResponse(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code)

	require.JSONEq(t, `{
        "pcfFqdn":"new.example.org",
        "bindLevel":"NF_INSTANCE",
        "mbsSessionId":{"tmgi":{"mbsServiceId":"000001","plmnId":{"mcc":"001","mnc":"01"}}}
    }`, rec.Body.String())
}
