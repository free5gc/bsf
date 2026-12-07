package dbfactory

import (
	"context"
	"fmt"

	"github.com/free5gc/bsf/internal/db"
	"github.com/free5gc/bsf/internal/db/mongodb"
	"github.com/free5gc/bsf/internal/db/postgresql"
	"github.com/free5gc/bsf/pkg/factory"
)

func Open(ctx context.Context, config *factory.DbConfig) (db.BsfDbOperation, error) {
	if config == nil {
		return nil, nil
	}
	switch config.Type {
	case "mongodb":
		return mongodb.Open(ctx, config.Mongodb.Name, config.Mongodb.Url, config.EnsureIndexes)
	case "postgresql":
		return postgresql.Open(ctx, config.Postgresql.URL, config.EnsureIndexes)
	default:
		return nil, fmt.Errorf("unsupported database type %q", config.Type)
	}
}
