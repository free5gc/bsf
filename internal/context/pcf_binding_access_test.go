package context_test

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	bsfContext "github.com/free5gc/bsf/internal/context"
)

func TestDiscoveryRefreshesOnlyReturnedMongoBinding(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("cache miss", func(mt *mtest.T) {
		synctest.Test(mt.T, func(t *testing.T) {
			ctx := &bsfContext.BSFContext{
				PcfBindings:     make(map[string]*bsfContext.PcfBinding),
				MongoDatabase:   mt.DB,
				MaxInactiveTime: time.Hour,
			}
			stale := time.Now().Add(-2 * time.Hour)
			doc := func(id string) bson.D {
				return bson.D{
					{Key: "_id", Value: id},
					{Key: "dnn", Value: "test"},
					{Key: "last_access_time", Value: stale},
				}
			}
			ns := mt.DB.Name() + "." + bsfContext.PCF_BINDINGS_COLLECTION
			mt.AddMockResponses(mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, doc("a"), doc("b")),
				mtest.CreateSuccessResponse())
			now := time.Now()
			matches := ctx.QueryPcfBindings("", "", "test", "", "", "", "", nil)
			synctest.Wait()
			require.Len(t, matches, 2)
			require.Equal(t, "a", matches[0].BindingId)
			require.Equal(t, now, ctx.PcfBindings["a"].LastAccessTime)
			require.Equal(t, stale.UnixMilli(), ctx.PcfBindings["b"].LastAccessTime.UnixMilli())

			commands := mt.GetAllStartedEvents()
			require.Len(t, commands, 2)
			require.Equal(t, "update", commands[1].CommandName)
			update := commands[1].Command.Lookup("updates", "0")
			require.Equal(t, "a", update.Document().Lookup("q", "_id").StringValue())
			require.Equal(t, now.UnixMilli(), update.Document().Lookup("u", "$max", "last_access_time").DateTime())
		})
	})
}

func TestConcurrentPCFBindingAccess(t *testing.T) {
	ctx := &bsfContext.BSFContext{
		PcfBindings:       make(map[string]*bsfContext.PcfBinding),
		MaxInactiveTime:   time.Hour,
		DefaultBindingTTL: 24 * time.Hour,
	}
	id := ctx.CreatePcfBinding(&bsfContext.PcfBinding{Dnn: "test"})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			ctx.QueryPcfBindings("", "", "test", "", "", "", "", nil)
			ctx.GetPcfBinding(id)
			ctx.CleanupExpiredBindings()
		})
	}
	wg.Wait()
	require.Contains(t, ctx.PcfBindings, id)
}
