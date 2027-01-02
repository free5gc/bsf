package processor_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	bsfContext "github.com/free5gc/bsf/internal/context"
	"github.com/free5gc/bsf/internal/sbi/processor"
)

const (
	deleteBindingID   = "binding-to-delete"
	deleteFailureBody = `{"status":500,"cause":"SYSTEM_FAILURE"}`
	deleteMissingBody = `{"status":404,"cause":"RESOURCE_NOT_FOUND"}`
)

func cachedBindingContext() *bsfContext.BSFContext {
	return &bsfContext.BSFContext{
		PcfBindings: map[string]*bsfContext.PcfBinding{
			deleteBindingID: {BindingId: deleteBindingID},
		},
	}
}

func deleteBindingRequest(t *testing.T, ctx *bsfContext.BSFContext) *httptest.ResponseRecorder {
	t.Helper()
	previous := bsfContext.BsfSelf
	bsfContext.BsfSelf = ctx
	defer func() { bsfContext.BsfSelf = previous }()

	router := gin.New()
	router.DELETE("/pcfBindings/:bindingId", processor.DeleteIndPCFBinding)
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, "/pcfBindings/"+deleteBindingID, nil)
	router.ServeHTTP(rec, req)
	return rec
}

func TestDeletePcfBindingPersistenceFailure(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("retain until retry succeeds", func(mt *mtest.T) {
		ctx := cachedBindingContext()
		ctx.MongoDatabase = mt.DB
		binding := ctx.PcfBindings[deleteBindingID]
		mt.AddMockResponses(
			mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 2, Message: "delete failed"}),
			mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}),
		)

		require.False(mt, ctx.DeletePcfBinding(deleteBindingID))
		require.Same(mt, binding, ctx.PcfBindings[deleteBindingID])
		require.True(mt, ctx.DeletePcfBinding(deleteBindingID))
		require.NotContains(mt, ctx.PcfBindings, deleteBindingID)
	})
}

func TestDeleteIndPCFBindingPersistenceFailure(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("write failure", func(mt *mtest.T) {
		ctx := cachedBindingContext()
		ctx.MongoDatabase = mt.DB
		binding := ctx.PcfBindings[deleteBindingID]
		mt.AddMockResponses(mtest.CreateWriteErrorsResponse(mtest.WriteError{Code: 2, Message: "delete failed"}))

		rec := deleteBindingRequest(mt.T, ctx)
		require.Equal(mt, http.StatusInternalServerError, rec.Code)
		require.JSONEq(mt, deleteFailureBody, rec.Body.String())
		require.Same(mt, binding, ctx.PcfBindings[deleteBindingID])
	})
	mt.Run("database only", func(mt *mtest.T) {
		ctx := &bsfContext.BSFContext{MongoDatabase: mt.DB, PcfBindings: make(map[string]*bsfContext.PcfBinding)}
		ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
		doc := bson.D{{Key: "_id", Value: deleteBindingID}}
		mt.AddMockResponses(
			mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, doc),
			mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 2, Message: "database error"}),
		)

		rec := deleteBindingRequest(mt.T, ctx)
		require.Equal(mt, http.StatusInternalServerError, rec.Code)
		require.Empty(mt, ctx.PcfBindings)
		events := mt.GetAllStartedEvents()
		require.Len(mt, events, 2)
		require.Equal(mt, "find", events[0].CommandName)
		require.Equal(mt, "delete", events[1].CommandName)
	})
}

func TestDeleteIndPCFBindingZeroDeleted(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("only cached", func(mt *mtest.T) {
		ctx := cachedBindingContext()
		ctx.MongoDatabase = mt.DB
		mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 0}))

		rec := deleteBindingRequest(mt.T, ctx)
		require.Equal(mt, http.StatusNoContent, rec.Code)
		require.Empty(mt, rec.Body.String())
		require.NotContains(mt, ctx.PcfBindings, deleteBindingID)
	})
}

func TestDeleteIndPCFBindingMemoryOnly(t *testing.T) {
	ctx := cachedBindingContext()
	rec := deleteBindingRequest(t, ctx)
	require.Equal(t, http.StatusNoContent, rec.Code)
	require.Empty(t, rec.Body.String())
	require.NotContains(t, ctx.PcfBindings, deleteBindingID)

	rec = deleteBindingRequest(t, ctx)
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.JSONEq(t, deleteMissingBody, rec.Body.String())
}

func TestDeleteIndPCFBindingLookup(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	ns := "bsf." + bsfContext.PCF_BINDINGS_COLLECTION
	badDoc := bson.D{{Key: "_id", Value: deleteBindingID}, {Key: "dnn", Value: bson.D{}}}
	for _, tc := range []struct {
		name     string
		response bson.D
		status   int
		body     string
	}{
		{
			"command error", mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 2, Message: "find failed"}),
			http.StatusInternalServerError, deleteFailureBody,
		},
		{
			"decode error", mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, badDoc),
			http.StatusInternalServerError, deleteFailureBody,
		},
		{
			"absent", mtest.CreateCursorResponse(0, ns, mtest.FirstBatch),
			http.StatusNotFound, deleteMissingBody,
		},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			ctx := &bsfContext.BSFContext{MongoDatabase: mt.DB, PcfBindings: make(map[string]*bsfContext.PcfBinding)}
			mt.AddMockResponses(tc.response)

			rec := deleteBindingRequest(mt.T, ctx)
			events := mt.GetAllStartedEvents()
			require.Len(mt, events, 1)
			require.Equal(mt, "find", events[0].CommandName)
			require.Empty(mt, ctx.PcfBindings)
			require.Equal(mt, tc.status, rec.Code)
			require.JSONEq(mt, tc.body, rec.Body.String())
		})
	}
}

func TestPcfBindingCleanupDiscoveryAfterDeleteFailure(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, name := range []string{"expired", "inactive", "supi", "pcfId"} {
		mt.Run(name, func(mt *mtest.T) {
			ctx := cachedBindingContext()
			ctx.MongoDatabase = mt.DB
			ctx.MaxInactiveTime = time.Hour
			binding := ctx.PcfBindings[deleteBindingID]
			binding.LastAccessTime = time.Now()
			past := binding.LastAccessTime.Add(-2 * time.Hour)
			supi, pcfID := "subscriber", "pcf"
			binding.Supi, binding.PcfId = &supi, &pcfID

			ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
			mt.AddMockResponses(
				mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 2, Message: "cleanup failed"}),
				mtest.CreateCursorResponse(0, ns, mtest.FirstBatch),
				mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 2, Message: "discovery failed"}),
			)
			switch name {
			case "expired":
				binding.ExpiryTime = &past
				ctx.CleanupExpiredBindings()
			case "inactive":
				binding.LastAccessTime = past
				ctx.CleanupExpiredBindings()
			case "supi":
				ctx.CleanupBySupi(supi)
			case "pcfId":
				ctx.CleanupByPcfId(pcfID)
			}

			// Exercise both an empty database result and a subsequent discovery read failure.
			discover := func() []*bsfContext.PcfBinding {
				return ctx.QueryPcfBindings(supi, "", "", "", "", "", "", nil)
			}
			require.Empty(mt, discover())
			require.Empty(mt, discover())
			require.NotContains(mt, ctx.PcfBindings, deleteBindingID)
			events := mt.GetAllStartedEvents()
			require.Len(mt, events, 3)
			require.Equal(mt, "delete", events[0].CommandName)
			require.Equal(mt, "find", events[1].CommandName)
			require.Equal(mt, "find", events[2].CommandName)
		})
	}
}
