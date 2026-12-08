package exporter

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/IBM/sarama"
	"github.com/go-kit/log"
	"github.com/go-kit/log/level"
	"github.com/prometheus/client_golang/prometheus"
)

// The broker list used for the consumer group fetch is debug output. At the
// default verbosity a scrape must not log it, or every scrape adds a line (#498).
func TestCollectDoesNotLogBrokersAtDefaultVerbosity(t *testing.T) {
	var buf bytes.Buffer
	// the default level, as at the default klog verbosity
	logger := level.NewFilter(log.NewLogfmtLogger(log.NewSyncWriter(&buf)), level.AllowInfo())

	initTopicMetricDescs()
	mock := sarama.NewMockBroker(t, 0)
	t.Cleanup(mock.Close)
	mock.SetHandlerByMap(map[string]sarama.MockResponse{
		"MetadataRequest": sarama.NewMockMetadataResponse(t).
			SetBroker(mock.Addr(), mock.BrokerID()),
		"ListGroupsRequest": sarama.NewMockListGroupsResponse(t),
	})

	config := sarama.NewConfig()
	config.ApiVersionsRequest = false
	client, err := sarama.NewClient([]string{mock.Addr()}, config)
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	e := &Exporter{
		logger:              logger,
		client:              client,
		topicFilter:         regexp.MustCompile(".*"),
		topicExclude:        regexp.MustCompile("^$"),
		groupFilter:         regexp.MustCompile(".*"),
		groupExclude:        regexp.MustCompile("^$"),
		nextMetadataRefresh: time.Now().Add(time.Hour),
		topicWorkers:        1,
		groupWorkers:        1,
		groupMetricsTimeout: time.Second,
	}
	ch := make(chan prometheus.Metric, 100)
	e.collect(ch)
	close(ch)
	for range ch {
	}

	if strings.Contains(buf.String(), mock.Addr()) {
		t.Errorf("scrape logged the broker list at the default verbosity:\n%s", buf.String())
	}
}
