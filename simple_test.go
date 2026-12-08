package main

import (
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/IBM/sarama"
	gokitlog "github.com/go-kit/log"
	"github.com/grafana/kafka_exporter/exporter"
)

var bootstrap_servers = []string{"localhost:9092"}

func TestSmoke(t *testing.T) {
	log.Print("testing " + t.Name())

	if !assumeKafka() {
		t.Skip("Kafka is not running ... skipping the test")
		return
	}

	go runServer()

	execute(func(resp *http.Response) {
		log.Println(resp.Status)

		defer resp.Body.Close()
		bytes, err := io.ReadAll(resp.Body)
		if err != nil {
			log.Fatalln(err)
		} else {
			log.Println(string(bytes))
		}
	})
}

func assumeKafka() bool {
	client, err := sarama.NewClient(bootstrap_servers, nil)
	if err != nil {
		return false
	}
	defer client.Close()
	_, err = client.Topics()
	return err == nil
}

func execute(handler func(response *http.Response)) {
	e := errors.New("dummy")
	for e != nil {
		resp, err := http.Get("http://localhost:9304/metrics")
		if err != nil {
			time.Sleep(time.Millisecond * 100)
		}
		e = err
		if resp != nil {
			handler(resp)
		}
	}
}

func runServer() {
	opts := exporter.Options{}
	opts.Uri = bootstrap_servers
	opts.UriZookeeper = []string{"localhost:2181"}
	opts.KafkaVersion = sarama.V1_0_0_0.String()
	opts.MetadataRefreshInterval = "30s"
	setup("localhost:9304", "/metrics", ".*", "^$", ".*", "^$", false, opts, 0, gokitlog.NewLogfmtLogger(os.Stderr))
}
