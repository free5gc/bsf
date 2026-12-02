package dbfactory_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
)

const vendorMetric = int64(9007199254740993)

func addBindingExtensions(t *testing.T, f fixture, id string) {
	t.Helper()
	_, err := f.mongo.Collection("pcfBindings").UpdateByID(f.ctx, id, bson.M{"$set": bson.M{
		"vendor_tag": "top", "pcf_ip_endpoints.0.vendor_metric": vendorMetric,
	}})
	require.NoError(t, err)
}

func checkBindingExtensions(t *testing.T, f fixture, id string) {
	t.Helper()
	count, err := f.mongo.Collection("pcfBindings").CountDocuments(f.ctx, bson.M{
		"_id": id, "vendor_tag": "top", "pcf_ip_endpoints.0.vendor_metric": vendorMetric,
	})
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
}
