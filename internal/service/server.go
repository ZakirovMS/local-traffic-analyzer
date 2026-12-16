package service

import (
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	lta "github.com/ZakirovMS/local-traffic-analyzer/gen/proto/lta/v1"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/model"
)

type LtaServer struct {
	lta.UnimplementedLtaServiceServer
	engine *model.Engine
	dbConn *driver.Conn
}

func NewLtaServer(engine *model.Engine, dbConn *driver.Conn) *LtaServer {
	return &LtaServer{engine: engine, dbConn: dbConn}
}
