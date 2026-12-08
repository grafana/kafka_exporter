package exporter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/IBM/sarama"
	"github.com/aws/aws-msk-iam-sasl-signer-go/signer"
	"github.com/krallistic/kazoo-go"
	"github.com/panjf2000/ants/v2"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/go-kit/log"
	"github.com/go-kit/log/level"
)

const (
	namespace = "kafka"
	clientID  = "kafka_exporter"
)

// Defaults that New applies to unset Options fields. They match the
// command line defaults.
const (
	DefaultGroupWorkers        = 100
	DefaultGroupMetricsTimeout = "5m"
	DefaultMaxOffsets          = 1000
)

var (
	clusterBrokers                     *prometheus.Desc
	clusterBrokerInfo                  *prometheus.Desc
	topicPartitions                    *prometheus.Desc
	topicCurrentOffset                 *prometheus.Desc
	topicOldestOffset                  *prometheus.Desc
	topicPartitionLeader               *prometheus.Desc
	topicPartitionReplicas             *prometheus.Desc
	topicPartitionInSyncReplicas       *prometheus.Desc
	topicPartitionUsesPreferredReplica *prometheus.Desc
	topicUnderReplicatedPartition      *prometheus.Desc
	consumergroupCurrentOffset         *prometheus.Desc
	consumergroupCurrentOffsetSum      *prometheus.Desc
	consumergroupLag                   *prometheus.Desc
	consumergroupLagSum                *prometheus.Desc
	consumergroupLagZookeeper          *prometheus.Desc
	consumergroupMembers               *prometheus.Desc
	topicPartitionLagMillis            *prometheus.Desc
	lagDatapointUsedInterpolation      *prometheus.Desc
	lagDatapointUsedExtrapolation      *prometheus.Desc
)

// Exporter collects Kafka stats from the given server and exports them using
// the prometheus metrics package.
type Exporter struct {
	client                  sarama.Client
	topicFilter             *regexp.Regexp
	topicExclude            *regexp.Regexp
	groupFilter             *regexp.Regexp
	groupExclude            *regexp.Regexp
	mu                      sync.Mutex
	useZooKeeperLag         bool
	zookeeperClient         *kazoo.Kazoo
	nextMetadataRefresh     time.Time
	metadataRefreshInterval time.Duration
	offsetShowAll           bool
	topicWorkers            int
	groupWorkers            int
	allowConcurrent         bool
	sgMutex                 sync.Mutex
	sgWaitCh                chan struct{}
	sgChans                 []chan<- prometheus.Metric
	consumerGroupFetchAll   bool
	groupMetricsTimeout     time.Duration
	logger                  log.Logger
	consumerGroupLagTable   interpolationMap
	maxOffsets              int
}

// Options configures the Kafka connection and the collection.
type Options struct {
	Uri                      []string
	UseSASL                  bool
	UseSASLHandshake         bool
	SaslUsername             string
	SaslPassword             string
	SaslMechanism            string
	SaslDisablePAFXFast      bool
	SaslAwsRegion            string
	SaslOAuthBearerTokenUrl  string
	SaslOAuthBearerTokenFile string
	SaslOAuthBearerScopes    string
	UseTLS                   bool
	TlsServerName            string
	TlsCAFile                string
	TlsCertFile              string
	TlsKeyFile               string
	ServerUseTLS             bool
	ServerMutualAuthEnabled  bool
	ServerTlsCAFile          string
	ServerTlsCertFile        string
	ServerTlsKeyFile         string
	TlsInsecureSkipTLSVerify bool
	KafkaVersion             string
	UseZooKeeperLag          bool
	UriZookeeper             []string
	Labels                   string
	MetadataRefreshInterval  string
	ServiceName              string
	KerberosConfigPath       string
	Realm                    string
	KeyTabPath               string
	KerberosAuthType         string
	OffsetShowAll            bool
	TopicWorkers             int
	GroupWorkers             int
	AllowConcurrent          bool
	AllowAutoTopicCreation   bool
	GroupMetricsTimeout      string
	// MaxOffsets is the number of offsets per partition kept in the
	// interpolation table for the lag estimation.
	MaxOffsets int
}

type MSKAccessTokenProvider struct {
	region string
}

func (m *MSKAccessTokenProvider) Token() (*sarama.AccessToken, error) {
	token, _, err := signer.GenerateAuthToken(context.TODO(), m.region)
	return &sarama.AccessToken{Token: token}, err
}

type OAuth2Config interface {
	Token(ctx context.Context) (*oauth2.Token, error)
}

type oauthbearerTokenProvider struct {
	tokenExpiration time.Time
	token           string
	oauth2Config    OAuth2Config
}

func newOauthbearerTokenProvider(oauth2Config OAuth2Config) *oauthbearerTokenProvider {
	return &oauthbearerTokenProvider{
		tokenExpiration: time.Time{},
		token:           "",
		oauth2Config:    oauth2Config,
	}
}

func (o *oauthbearerTokenProvider) Token() (*sarama.AccessToken, error) {
	var accessToken string
	var err error

	if o.token != "" && time.Now().Before(o.tokenExpiration.Add(time.Duration(-2)*time.Second)) {
		accessToken = o.token
		err = nil
	} else {
		token, err := o.oauth2Config.Token(context.Background())
		if err == nil {
			accessToken = token.AccessToken
			o.token = token.AccessToken
			o.tokenExpiration = token.Expiry
		}
	}

	return &sarama.AccessToken{Token: accessToken}, err
}

// fileTokenProvider returns a bearer token read from a file on every call,
// supporting credentials that are rotated on disk (e.g. Kubernetes projected
// service account tokens).
type fileTokenProvider struct {
	path string
}

func (f *fileTokenProvider) Token() (*sarama.AccessToken, error) {
	data, err := os.ReadFile(f.path)
	if err != nil {
		return nil, fmt.Errorf("read oauthbearer token file %q: %w", f.path, err)
	}
	return &sarama.AccessToken{Token: strings.TrimSpace(string(data))}, nil
}

// CanReadCertAndKey returns true if the certificate and key files already exists,
// otherwise returns false. If lost one of cert and key, returns error.
func CanReadCertAndKey(certPath, keyPath string) (bool, error) {
	certReadable := canReadFile(certPath)
	keyReadable := canReadFile(keyPath)

	if !certReadable && !keyReadable {
		return false, nil
	}

	if !certReadable {
		return false, fmt.Errorf("error reading %s, certificate and key must be supplied as a pair", certPath)
	}

	if !keyReadable {
		return false, fmt.Errorf("error reading %s, certificate and key must be supplied as a pair", keyPath)
	}

	return true, nil
}

// If the file represented by path exists and
// readable, returns true otherwise returns false.
func canReadFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}

	defer f.Close()

	return true
}

// New returns an initialized Exporter.
func New(logger log.Logger, opts Options, topicFilter string, topicExclude string, groupFilter string, groupExclude string) (*Exporter, error) {
	if logger == nil {
		logger = defaultLogger()
	}
	var zookeeperClient *kazoo.Kazoo
	config := sarama.NewConfig()
	config.ClientID = clientID
	kafkaVersion, err := sarama.ParseKafkaVersion(opts.KafkaVersion)
	if err != nil {
		return nil, err
	}
	config.Version = kafkaVersion

	if opts.UseSASL {
		// Convert to lowercase so that SHA512 and SHA256 is still valid
		opts.SaslMechanism = strings.ToLower(opts.SaslMechanism)

		saslUsername := opts.SaslUsername
		if saslUsername == "" {
			saslUsername = os.Getenv("SASL_USER_NAME")
		}

		saslPassword := opts.SaslPassword
		if saslPassword == "" {
			saslPassword = os.Getenv("SASL_USER_PASSWORD")
		}

		switch opts.SaslMechanism {
		case "scram-sha512":
			config.Net.SASL.SCRAMClientGeneratorFunc = func() sarama.SCRAMClient { return &XDGSCRAMClient{HashGeneratorFcn: SHA512} }
			config.Net.SASL.Mechanism = sarama.SASLMechanism(sarama.SASLTypeSCRAMSHA512)
		case "scram-sha256":
			config.Net.SASL.SCRAMClientGeneratorFunc = func() sarama.SCRAMClient { return &XDGSCRAMClient{HashGeneratorFcn: SHA256} }
			config.Net.SASL.Mechanism = sarama.SASLMechanism(sarama.SASLTypeSCRAMSHA256)
		case "gssapi":
			config.Net.SASL.Mechanism = sarama.SASLMechanism(sarama.SASLTypeGSSAPI)
			config.Net.SASL.GSSAPI.ServiceName = opts.ServiceName
			config.Net.SASL.GSSAPI.KerberosConfigPath = opts.KerberosConfigPath
			config.Net.SASL.GSSAPI.Realm = opts.Realm
			config.Net.SASL.GSSAPI.Username = saslUsername
			if opts.KerberosAuthType == "keytabAuth" {
				config.Net.SASL.GSSAPI.AuthType = sarama.KRB5_KEYTAB_AUTH
				config.Net.SASL.GSSAPI.KeyTabPath = opts.KeyTabPath
			} else {
				config.Net.SASL.GSSAPI.AuthType = sarama.KRB5_USER_AUTH
				config.Net.SASL.GSSAPI.Password = saslPassword
			}
			if opts.SaslDisablePAFXFast {
				config.Net.SASL.GSSAPI.DisablePAFXFAST = true
			}
		case "awsiam":
			config.Net.SASL.Mechanism = sarama.SASLMechanism(sarama.SASLTypeOAuth)
			config.Net.SASL.TokenProvider = &MSKAccessTokenProvider{region: opts.SaslAwsRegion}
		case "oauthbearer":
			config.Net.SASL.Mechanism = sarama.SASLMechanism(sarama.SASLTypeOAuth)
			tokenFile := opts.SaslOAuthBearerTokenFile
			if tokenFile == "" {
				tokenFile = os.Getenv("SASL_OAUTHBEARER_TOKEN_FILE")
			}
			if tokenFile != "" {
				config.Net.SASL.TokenProvider = &fileTokenProvider{path: tokenFile}
			} else {
				tokenUrl := opts.SaslOAuthBearerTokenUrl
				if tokenUrl == "" {
					tokenUrl = os.Getenv("SASL_OAUTHBEARER_TOKEN_URL")
				}
				if tokenUrl == "" {
					return nil, errors.New("sasl.oauthbearer-token-url or sasl.oauthbearer-token-file must be configured (or SASL_OAUTHBEARER_TOKEN_URL / SASL_OAUTHBEARER_TOKEN_FILE environment variable must be set) when using the OAuthBearer SASL mechanism")
				}
				if saslUsername == "" {
					return nil, errors.New("sasl.username must be configured or SASL_USER_NAME environment variable must be set when using the OAuthBearer SASL mechanism with sasl.oauthbearer-token-url")
				}
				oauth2Config := clientcredentials.Config{
					TokenURL:     tokenUrl,
					ClientID:     saslUsername,
					ClientSecret: saslPassword,
					Scopes:       strings.Split(opts.SaslOAuthBearerScopes, ","),
				}
				config.Net.SASL.TokenProvider = newOauthbearerTokenProvider(&oauth2Config)
			}
		case "", "plain":
		default:
			return nil, fmt.Errorf(
				`invalid sasl mechanism %q: can only be "scram-sha256", "scram-sha512", "gssapi", "awsiam" or "plain"`,
				opts.SaslMechanism,
			)
		}

		config.Net.SASL.Enable = true
		config.Net.SASL.Handshake = opts.UseSASLHandshake

		if saslUsername != "" {
			config.Net.SASL.User = saslUsername
		}

		if saslPassword != "" {
			config.Net.SASL.Password = saslPassword
		}
	}

	if opts.UseTLS {
		config.Net.TLS.Enable = true

		config.Net.TLS.Config = &tls.Config{
			ServerName:         opts.TlsServerName,
			InsecureSkipVerify: opts.TlsInsecureSkipTLSVerify,
		}

		if opts.TlsCAFile != "" {
			if ca, err := os.ReadFile(opts.TlsCAFile); err == nil {
				config.Net.TLS.Config.RootCAs = x509.NewCertPool()
				if !config.Net.TLS.Config.RootCAs.AppendCertsFromPEM(ca) {
					return nil, fmt.Errorf("no PEM certificates found in tls.ca-file %q", opts.TlsCAFile)
				}
			} else {
				return nil, err
			}
		}

		canReadCertAndKey, err := CanReadCertAndKey(opts.TlsCertFile, opts.TlsKeyFile)
		if err != nil {
			return nil, fmt.Errorf("error reading cert and key: %w", err)
		}
		if canReadCertAndKey {
			cert, err := tls.LoadX509KeyPair(opts.TlsCertFile, opts.TlsKeyFile)
			if err == nil {
				config.Net.TLS.Config.Certificates = []tls.Certificate{cert}
			} else {
				return nil, err
			}
		}
	}

	if opts.UseZooKeeperLag {
		level.Debug(logger).Log("msg", "Using zookeeper lag, so connecting to zookeeper")
		zookeeperClient, err = kazoo.NewKazoo(opts.UriZookeeper, nil)
		if err != nil {
			return nil, fmt.Errorf("error connecting to zookeeper: %w", err)
		}
	}

	if opts.GroupMetricsTimeout == "" {
		opts.GroupMetricsTimeout = DefaultGroupMetricsTimeout
	}
	if opts.GroupWorkers <= 0 {
		opts.GroupWorkers = DefaultGroupWorkers
	}
	if opts.MaxOffsets <= 0 {
		opts.MaxOffsets = DefaultMaxOffsets
	}

	groupMetricsTimeout, err := time.ParseDuration(opts.GroupMetricsTimeout)
	if err != nil {
		return nil, fmt.Errorf("Cannot parse group metrics timeout: %w", err)
	}

	interval, err := time.ParseDuration(opts.MetadataRefreshInterval)
	if err != nil {
		return nil, fmt.Errorf("Cannot parse metadata refresh interval: %w", err)
	}

	config.Metadata.RefreshFrequency = interval

	config.Metadata.AllowAutoTopicCreation = opts.AllowAutoTopicCreation

	client, err := sarama.NewClient(opts.Uri, config)
	if err != nil {
		return nil, fmt.Errorf("Error Init Kafka Client: %w", err)
	}

	level.Debug(logger).Log("msg", "Done Init Clients")
	initDescs(parseLabels(opts.Labels))
	// Init our exporter.
	return &Exporter{
		client:                  client,
		topicFilter:             regexp.MustCompile(topicFilter),
		topicExclude:            regexp.MustCompile(topicExclude),
		groupFilter:             regexp.MustCompile(groupFilter),
		groupExclude:            regexp.MustCompile(groupExclude),
		useZooKeeperLag:         opts.UseZooKeeperLag,
		zookeeperClient:         zookeeperClient,
		nextMetadataRefresh:     time.Now(),
		metadataRefreshInterval: interval,
		offsetShowAll:           opts.OffsetShowAll,
		topicWorkers:            opts.TopicWorkers,
		groupWorkers:            opts.GroupWorkers,
		allowConcurrent:         opts.AllowConcurrent,
		sgMutex:                 sync.Mutex{},
		sgWaitCh:                nil,
		sgChans:                 []chan<- prometheus.Metric{},
		consumerGroupFetchAll:   config.Version.IsAtLeast(sarama.V2_0_0_0),
		groupMetricsTimeout:     groupMetricsTimeout,
		logger:                  logger,
		maxOffsets:              opts.MaxOffsets,
	}, nil
}

// defaultLogger is used when New gets a nil logger: it writes info and
// higher to stderr, so logs are never silently dropped.
func defaultLogger() log.Logger {
	return level.NewFilter(log.NewLogfmtLogger(log.NewSyncWriter(os.Stderr)), level.AllowInfo())
}

// getLogger returns the logger passed to New, or the default logger for an
// Exporter built without New.
func (e *Exporter) getLogger() log.Logger {
	if e.logger == nil {
		return defaultLogger()
	}
	return e.logger
}

func (e *Exporter) newCollectMetadata() *collectMetadata {
	m := newCollectMetadata(e.client)
	m.logger = e.getLogger()
	return m
}

// Close closes the Kafka client.
func (e *Exporter) Close() {
	if e.client != nil {
		_ = e.client.Close()
	}
}

func (e *Exporter) fetchOffsetVersion() int16 {
	version := e.client.Config().Version
	if e.client.Config().Version.IsAtLeast(sarama.V2_0_0_0) {
		return 4
	} else if version.IsAtLeast(sarama.V0_10_2_0) {
		return 2
	} else if version.IsAtLeast(sarama.V0_8_2_2) {
		return 1
	}
	return 0
}

// Describe describes all the metrics ever exported by the Kafka exporter. It
// implements prometheus.Collector.
func (e *Exporter) Describe(ch chan<- *prometheus.Desc) {
	ch <- clusterBrokers
	ch <- topicCurrentOffset
	ch <- topicOldestOffset
	ch <- topicPartitions
	ch <- topicPartitionLeader
	ch <- topicPartitionReplicas
	ch <- topicPartitionInSyncReplicas
	ch <- topicPartitionUsesPreferredReplica
	ch <- topicUnderReplicatedPartition
	ch <- consumergroupCurrentOffset
	ch <- consumergroupCurrentOffsetSum
	ch <- consumergroupLag
	ch <- consumergroupLagZookeeper
	ch <- consumergroupLagSum
	ch <- topicPartitionLagMillis
	ch <- lagDatapointUsedInterpolation
	ch <- lagDatapointUsedExtrapolation
}

// Collect fetches the stats from configured Kafka location and delivers them
// as Prometheus metrics. It implements prometheus.Collector.
func (e *Exporter) Collect(ch chan<- prometheus.Metric) {
	if e.allowConcurrent {
		e.collect(ch)
		return
	}
	// Locking to avoid race add
	e.sgMutex.Lock()
	e.sgChans = append(e.sgChans, ch)
	// Safe to compare length since we own the Lock
	if len(e.sgChans) == 1 {
		e.sgWaitCh = make(chan struct{})
		go e.collectChans(e.sgWaitCh)
	} else {
		level.Debug(e.getLogger()).Log("msg", "concurrent calls detected, waiting for first to finish")
	}
	// Put in another variable to ensure not overwriting it in another Collect once we wait
	waiter := e.sgWaitCh
	e.sgMutex.Unlock()
	// Released lock, we have insurance that our chan will be part of the collectChan slice
	<-waiter
	// collectChan finished
}

func (e *Exporter) collectChans(quit chan struct{}) {
	original := make(chan prometheus.Metric)
	container := make([]prometheus.Metric, 0, 100)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for metric := range original {
			container = append(container, metric)
		}
	}()
	e.collect(original)
	close(original)
	<-done
	// Lock to avoid modification on the channel slice
	e.sgMutex.Lock()
	for _, ch := range e.sgChans {
		for _, metric := range container {
			ch <- metric
		}
	}
	// Reset the slice
	e.sgChans = e.sgChans[:0]
	// Notify remaining waiting Collect they can return
	close(quit)
	// Release the lock so Collect can append to the slice again
	e.sgMutex.Unlock()
}

// topicGone reports whether err means the topic itself was deleted. sarama
// refreshes metadata before returning ErrUnknownTopicOrPartition and drops the
// topic from its cache only if the topic is gone; an unknown partition of a
// live topic is left as is.
func (e *Exporter) topicGone(topic string, err error) bool {
	if !errors.Is(err, sarama.ErrUnknownTopicOrPartition) {
		return false
	}
	topics, err := e.client.Topics()
	return err == nil && !slices.Contains(topics, topic)
}

func (e *Exporter) collect(ch chan<- prometheus.Metric) {
	wg := sync.WaitGroup{}
	ch <- prometheus.MustNewConstMetric(
		clusterBrokers, prometheus.GaugeValue, float64(len(e.client.Brokers())),
	)
	for _, b := range e.client.Brokers() {
		ch <- prometheus.MustNewConstMetric(
			clusterBrokerInfo, prometheus.GaugeValue, 1, strconv.Itoa(int(b.ID())), b.Addr(),
		)
	}

	offset := make(map[string]map[int32]int64)

	now := time.Now()

	if now.After(e.nextMetadataRefresh) {
		level.Debug(e.getLogger()).Log("msg", "Refreshing client metadata")

		if err := e.client.RefreshMetadata(); err != nil {
			level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot refresh topics, using cached data: %v", err))
		}

		level.Debug(e.getLogger()).Log("msg", fmt.Sprintf("Took %v to refresh metadata", time.Since(now)))
		e.consumerGroupLagTable.Prune(e.getLogger(), e.client, e.maxOffsets)
		e.nextMetadataRefresh = now.Add(e.metadataRefreshInterval)
	}

	now = time.Now()
	topics, err := e.client.Topics()
	if err != nil {
		level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot get topics: %v", err))
		return
	}

	level.Debug(e.getLogger()).Log("msg", fmt.Sprintf("Took %v to get topics", time.Since(now)))
	level.Debug(e.getLogger()).Log("msg", fmt.Sprintf("Found %v topics", len(topics)))
	topicChannel := make(chan string)
	version := e.client.Config().Version
	newestOffsets := newOffsetBatch(version, sarama.OffsetNewest)
	oldestOffsets := newOffsetBatch(version, sarama.OffsetOldest)
	meta := e.newCollectMetadata()

	getTopicMetrics := func(topic string) {
		defer wg.Done()

		if !e.topicFilter.MatchString(topic) || e.topicExclude.MatchString(topic) {
			return
		}

		partitions, err := e.client.Partitions(topic)
		if err != nil {
			level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot get partitions of topic %s: %v", topic, err))
			return
		}
		ch <- prometheus.MustNewConstMetric(
			topicPartitions, prometheus.GaugeValue, float64(len(partitions)), topic,
		)
		e.mu.Lock()
		offset[topic] = make(map[int32]int64, len(partitions))
		e.mu.Unlock()
		// A deleted topic costs metadata retries on every remaining partition and
		// stalls the collect.
		topicGone := func(err error) bool {
			if !e.topicGone(topic, err) {
				return false
			}
			level.Warn(e.getLogger()).Log("msg", fmt.Sprintf("Topic %s no longer exists, skipping its remaining partitions", topic))
			meta.markDeleted(topic)
			return true
		}
		for _, partition := range partitions {
			var broker *sarama.Broker
			var err error = sarama.ErrLeaderNotAvailable
			if meta.hasLeader(topic, partition) {
				broker, err = e.client.Leader(topic, partition)
			}
			if err != nil {
				level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot get leader of topic %s partition %d: %v", topic, partition, err))
				if topicGone(err) {
					return
				}
			} else {
				ch <- prometheus.MustNewConstMetric(
					topicPartitionLeader, prometheus.GaugeValue, float64(broker.ID()), topic, strconv.FormatInt(int64(partition), 10),
				)
				newestOffsets.add(broker, topic, partition)
				oldestOffsets.add(broker, topic, partition)
			}

			replicas, err := e.client.Replicas(topic, partition)
			if err != nil {
				level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot get replicas of topic %s partition %d: %v", topic, partition, err))
				if topicGone(err) {
					return
				}
			} else {
				ch <- prometheus.MustNewConstMetric(
					topicPartitionReplicas, prometheus.GaugeValue, float64(len(replicas)), topic, strconv.FormatInt(int64(partition), 10),
				)
			}

			inSyncReplicas, err := e.client.InSyncReplicas(topic, partition)
			if err != nil {
				level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot get in-sync replicas of topic %s partition %d: %v", topic, partition, err))
				if topicGone(err) {
					return
				}
			} else {
				ch <- prometheus.MustNewConstMetric(
					topicPartitionInSyncReplicas, prometheus.GaugeValue, float64(len(inSyncReplicas)), topic, strconv.FormatInt(int64(partition), 10),
				)
			}

			if broker != nil && replicas != nil && len(replicas) > 0 && broker.ID() == replicas[0] {
				ch <- prometheus.MustNewConstMetric(
					topicPartitionUsesPreferredReplica, prometheus.GaugeValue, float64(1), topic, strconv.FormatInt(int64(partition), 10),
				)
			} else {
				ch <- prometheus.MustNewConstMetric(
					topicPartitionUsesPreferredReplica, prometheus.GaugeValue, float64(0), topic, strconv.FormatInt(int64(partition), 10),
				)
			}

			if replicas != nil && inSyncReplicas != nil && len(inSyncReplicas) < len(replicas) {
				ch <- prometheus.MustNewConstMetric(
					topicUnderReplicatedPartition, prometheus.GaugeValue, float64(1), topic, strconv.FormatInt(int64(partition), 10),
				)
			} else {
				ch <- prometheus.MustNewConstMetric(
					topicUnderReplicatedPartition, prometheus.GaugeValue, float64(0), topic, strconv.FormatInt(int64(partition), 10),
				)
			}
		}
	}

	loopTopics := func() {
		ok := true
		for ok {
			topic, open := <-topicChannel
			ok = open
			if open {
				getTopicMetrics(topic)
			}
		}
	}

	minx := func(x int, y int) int {
		if x < y {
			return x
		} else {
			return y
		}
	}

	N := len(topics)
	if N > 1 {
		N = minx(N/2, e.topicWorkers)
	}

	for w := 1; w <= N; w++ {
		go loopTopics()
	}

	for _, topic := range topics {
		if e.topicFilter.MatchString(topic) && !e.topicExclude.MatchString(topic) {
			wg.Add(1)
			topicChannel <- topic
		}
	}
	close(topicChannel)

	now = time.Now()
	wg.Wait()
	level.Debug(e.getLogger()).Log("msg", fmt.Sprintf("Took %v to get topic metrics", time.Since(now)))

	now = time.Now()
	results := e.fetchOffsets(meta, newestOffsets, oldestOffsets)
	newest, oldest := results[0], results[1]
	level.Debug(e.getLogger()).Log("msg", fmt.Sprintf("Took %v to get topic offsets", time.Since(now)))

	for topic, partitions := range newest.offsets {
		for partition, currentOffset := range partitions {
			offset[topic][partition] = currentOffset
			ch <- prometheus.MustNewConstMetric(
				topicCurrentOffset, prometheus.GaugeValue, float64(currentOffset), topic, strconv.FormatInt(int64(partition), 10),
			)
		}
	}
	for topic, partitions := range oldest.offsets {
		for partition, oldestOffset := range partitions {
			ch <- prometheus.MustNewConstMetric(
				topicOldestOffset, prometheus.GaugeValue, float64(oldestOffset), topic, strconv.FormatInt(int64(partition), 10),
			)
		}
	}

	if e.useZooKeeperLag {
		for topic, partitions := range newest.offsets {
			for partition, currentOffset := range partitions {
				ConsumerGroups, err := e.zookeeperClient.Consumergroups()
				if err != nil {
					level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot get consumer group %v", err))
				}

				for _, group := range ConsumerGroups {
					offset, _ := group.FetchOffset(topic, partition)
					if offset > 0 {
						consumerGroupLag := currentOffset - offset
						ch <- prometheus.MustNewConstMetric(
							consumergroupLagZookeeper, prometheus.GaugeValue, float64(consumerGroupLag), group.Name, topic, strconv.FormatInt(int64(partition), 10),
						)
					}
				}
			}
		}
	}

	pool, err := ants.NewPool(e.groupWorkers)
	if err != nil {
		level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot create pool: %v", err))
		return
	}
	// Defer pool release here in case function exits early due to error.
	// Even though we do another release below, this is fine (double release is a no-op).
	defer pool.Release()

	getConsumerGroupMetrics := func(broker *sarama.Broker) {
		defer wg.Done()

		// client.Brokers() also returns the brokers nothing has talked to yet, such as
		// one that leads no partition. Without a connection, ListGroups fails and the
		// groups that broker coordinates are missing from the scrape.
		if err := broker.Open(e.client.Config()); err != nil && err != sarama.ErrAlreadyConnected {
			level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot connect to broker %d: %v", broker.ID(), err))
			return
		}

		version := e.client.Config().Version
		groups, err := broker.ListGroups(newListGroupsRequest(version))
		if err != nil {
			level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot get consumer group: %v", err))
			return
		}
		groupIds := make([]string, 0)
		for groupId := range groups.Groups {
			if e.groupFilter.MatchString(groupId) && !e.groupExclude.MatchString(groupId) {
				groupIds = append(groupIds, groupId)
			}
		}
		groupInfos, err := describeGroupsByType(e.getLogger(), broker, groupIds, groups.GroupsData, version)
		if err != nil {
			level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot describe all consumer groups on broker %s: %v", broker.Addr(), err))
		}

		for _, group := range groupInfos {
			err := pool.Submit(func() {
				e.emitGroupMetricsIn(meta, group, broker, offset, ch)
			})
			if err != nil {
				level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot submit task to pool: %v", err))
				return
			}
		}
	}

	level.Debug(e.getLogger()).Log("msg", "Fetching consumer group metrics")
	if len(e.client.Brokers()) > 0 {
		uniqueBrokerAddresses := make(map[string]bool)
		var servers []string
		for _, broker := range e.client.Brokers() {
			normalizedAddress := strings.ToLower(broker.Addr())
			if !uniqueBrokerAddresses[normalizedAddress] {
				uniqueBrokerAddresses[normalizedAddress] = true
				servers = append(servers, broker.Addr())
			}
		}
		level.Debug(e.getLogger()).Log("msg", fmt.Sprintf("Fetching consumer group metrics from brokers %v", servers))
		for _, broker := range e.client.Brokers() {
			for _, server := range servers {
				if server == broker.Addr() {
					wg.Add(1)
					go getConsumerGroupMetrics(broker)
				}
			}
		}
		now = time.Now()
		wg.Wait()
		err = pool.ReleaseTimeout(e.groupMetricsTimeout)
		if err != nil {
			level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Failed to release pool: %v", err))
		}

		level.Debug(e.getLogger()).Log("msg", fmt.Sprintf("Took %v to get consumer group metrics", time.Since(now)))
	} else {
		level.Error(e.getLogger()).Log("msg", "No valid broker, cannot get consumer group metrics")
	}

	level.Debug(e.getLogger()).Log("msg", "Calculating consumer group lag estimation")
	e.metricsForLag(ch)
}

func (e *Exporter) emitGroupMetrics(group consumerGroupInfo, broker *sarama.Broker, offsetMap map[string]map[int32]int64, ch chan<- prometheus.Metric) {
	e.emitGroupMetricsIn(e.newCollectMetadata(), group, broker, offsetMap, ch)
}

func (e *Exporter) emitGroupMetricsIn(meta *collectMetadata, group consumerGroupInfo, broker *sarama.Broker, offsetMap map[string]map[int32]int64, ch chan<- prometheus.Metric) {
	ch <- prometheus.MustNewConstMetric(
		consumergroupMembers, prometheus.GaugeValue, float64(group.memberCount), group.id,
	)

	partitions := groupOffsetPartitions(group, offsetMap, e.offsetShowAll)
	if !e.offsetShowAll && len(partitions) == 0 {
		return
	}

	offsetFetchRequest := sarama.OffsetFetchRequest{ConsumerGroup: group.id, Version: e.fetchOffsetVersion()}
	for topic, topicPartitions := range partitions {
		for _, partition := range topicPartitions {
			offsetFetchRequest.AddPartition(topic, partition)
		}
	}

	// make a copy of the broker since each broker object does not support concurrent requests
	brokerCopy := sarama.NewBroker(broker.Addr())
	if err := brokerCopy.Open(e.client.Config()); err != nil {
		level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot connect to broker %s: %v", brokerCopy.Addr(), err))
		return
	}
	defer brokerCopy.Close()
	offsetFetchResponse, err := brokerCopy.FetchOffset(&offsetFetchRequest)
	if err != nil {
		level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot get offset of group %s: %v", group.id, err))
		return
	}

	consumed := make(map[string]map[int32]*sarama.OffsetFetchResponseBlock)
	for topic, partitions := range offsetFetchResponse.Blocks {
		// If the topic is not consumed by that consumer group, skip it
		for _, offsetFetchResponseBlock := range partitions {
			// Kafka will return -1 if there is no offset associated with a topic-partition under that consumer group
			if offsetFetchResponseBlock.Offset != -1 {
				consumed[topic] = partitions
				break
			}
		}
	}

	// The newest offsets are read after the group's, so lag is not negative.
	newestOffsets := newOffsetBatch(e.client.Config().Version, sarama.OffsetNewest)
	deleted := make(map[string]bool)
	for topic, partitions := range consumed {
		if meta.isDeleted(topic) {
			deleted[topic] = true
			continue
		}
		for partition, offsetFetchResponseBlock := range partitions {
			if offsetFetchResponseBlock.Err != sarama.ErrNoError || !meta.hasLeader(topic, partition) {
				continue
			}
			leader, err := e.client.Leader(topic, partition)
			if err != nil {
				level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Cannot get leader of topic %s partition %d: %v", topic, partition, err))
				// A group's offsets for a deleted topic still reach this loop; without
				// this, every partition repeats the metadata retries.
				if e.topicGone(topic, err) {
					level.Warn(e.getLogger()).Log("msg", fmt.Sprintf("Topic %s no longer exists, skipping its remaining partitions for group %s", topic, group.id))
					meta.markDeleted(topic)
					deleted[topic] = true
					break
				}
				continue
			}
			newestOffsets.add(leader, topic, partition)
		}
	}
	newest := e.fetchOffsets(meta, newestOffsets)[0]
	for topic, err := range newest.errs {
		if !deleted[topic] && (meta.isDeleted(topic) || e.topicGone(topic, err)) {
			level.Warn(e.getLogger()).Log("msg", fmt.Sprintf("Topic %s no longer exists, skipping its lag for group %s", topic, group.id))
			meta.markDeleted(topic)
			deleted[topic] = true
		}
	}

	for topic, partitions := range consumed {
		var currentOffsetSum int64
		var lagSum int64
		// another group may have confirmed the deletion after this one's checks
		gone := deleted[topic] || meta.isDeleted(topic)
		for partition, offsetFetchResponseBlock := range partitions {
			err := offsetFetchResponseBlock.Err
			if err != sarama.ErrNoError {
				level.Error(e.getLogger()).Log("msg", fmt.Sprintf("Error for  partition %d :%v", partition, err.Error()))
				continue
			}
			currentOffset := offsetFetchResponseBlock.Offset
			if currentOffset != -1 {
				currentOffsetSum += currentOffset
			}
			ch <- prometheus.MustNewConstMetric(
				consumergroupCurrentOffset, prometheus.GaugeValue, float64(currentOffset), group.id, topic, strconv.FormatInt(int64(partition), 10),
			)
			if gone {
				continue
			}
			currentPartitionOffset, ok := newest.offsets[topic][partition]
			if !ok {
				continue
			}
			if currentPartitionOffset != -1 {
				e.consumerGroupLagTable.createOrUpdate(group.id, topic, partition, currentPartitionOffset)
			}
			var lag int64
			if offsetFetchResponseBlock.Offset == -1 {
				lag = -1
			} else {
				// writes to the offset map are only performed in the topic phase of collect(), which is guaranteed to be done before this point
				// no mutex required for concurrent reads
				if offset, ok := offsetMap[topic][partition]; ok {
					if currentPartitionOffset == -1 {
						currentPartitionOffset = offset
					}
				}
				lag = currentPartitionOffset - offsetFetchResponseBlock.Offset
				lagSum += lag
			}

			ch <- prometheus.MustNewConstMetric(
				consumergroupLag, prometheus.GaugeValue, float64(lag), group.id, topic, strconv.FormatInt(int64(partition), 10),
			)
		}
		if gone {
			continue
		}
		ch <- prometheus.MustNewConstMetric(
			consumergroupCurrentOffsetSum, prometheus.GaugeValue, float64(currentOffsetSum), group.id, topic,
		)
		ch <- prometheus.MustNewConstMetric(
			consumergroupLagSum, prometheus.GaugeValue, float64(lagSum), group.id, topic,
		)
	}
}

// initDescs builds the metric descriptors, with labels as constant labels.
func initDescs(labels map[string]string) {
	clusterBrokers = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "", "brokers"),
		"Number of Brokers in the Kafka Cluster.",
		nil, labels,
	)
	clusterBrokerInfo = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "", "broker_info"),
		"Information about the Kafka Broker.",
		[]string{"id", "address"}, labels,
	)
	topicPartitions = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "topic", "partitions"),
		"Number of partitions for this Topic",
		[]string{"topic"}, labels,
	)
	topicCurrentOffset = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "topic", "partition_current_offset"),
		"Current Offset of a Broker at Topic/Partition",
		[]string{"topic", "partition"}, labels,
	)
	topicOldestOffset = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "topic", "partition_oldest_offset"),
		"Oldest Offset of a Broker at Topic/Partition",
		[]string{"topic", "partition"}, labels,
	)

	topicPartitionLeader = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "topic", "partition_leader"),
		"Leader Broker ID of this Topic/Partition",
		[]string{"topic", "partition"}, labels,
	)

	topicPartitionReplicas = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "topic", "partition_replicas"),
		"Number of Replicas for this Topic/Partition",
		[]string{"topic", "partition"}, labels,
	)

	topicPartitionInSyncReplicas = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "topic", "partition_in_sync_replica"),
		"Number of In-Sync Replicas for this Topic/Partition",
		[]string{"topic", "partition"}, labels,
	)

	topicPartitionUsesPreferredReplica = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "topic", "partition_leader_is_preferred"),
		"1 if Topic/Partition is using the Preferred Broker",
		[]string{"topic", "partition"}, labels,
	)

	topicUnderReplicatedPartition = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "topic", "partition_under_replicated_partition"),
		"1 if Topic/Partition is under Replicated",
		[]string{"topic", "partition"}, labels,
	)

	consumergroupCurrentOffset = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "consumergroup", "current_offset"),
		"Current Offset of a ConsumerGroup at Topic/Partition",
		[]string{"consumergroup", "topic", "partition"}, labels,
	)

	consumergroupCurrentOffsetSum = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "consumergroup", "current_offset_sum"),
		"Current Offset of a ConsumerGroup at Topic for all partitions",
		[]string{"consumergroup", "topic"}, labels,
	)

	consumergroupLag = prometheus.NewDesc(
		// upstream: kafka_consumergroup_lag. The fork keeps its earlier name.
		prometheus.BuildFQName(namespace, "consumergroup", "uncommitted_offsets"),
		"Current Approximate count of uncommitted offsets for a ConsumerGroup at Topic/Partition",
		[]string{"consumergroup", "topic", "partition"}, labels,
	)

	consumergroupLagZookeeper = prometheus.NewDesc(
		// upstream: kafka_consumergroupzookeeper_lag_zookeeper. The fork keeps its earlier name.
		prometheus.BuildFQName(namespace, "consumergroupzookeeper", "uncommitted_offsets_zookeeper"),
		"Current Approximate count of uncommitted offsets(zookeeper) for a ConsumerGroup at Topic/Partition",
		[]string{"consumergroup", "topic", "partition"}, nil,
	)

	consumergroupLagSum = prometheus.NewDesc(
		// upstream: kafka_consumergroup_lag_sum. The fork keeps its earlier name.
		prometheus.BuildFQName(namespace, "consumergroup", "uncommitted_offsets_sum"),
		"Current Approximate count of uncommitted offsets for a ConsumerGroup at Topic for all partitions",
		[]string{"consumergroup", "topic"}, labels,
	)

	consumergroupMembers = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "consumergroup", "members"),
		"Amount of members in a consumer group",
		[]string{"consumergroup"}, labels,
	)

	topicPartitionLagMillis = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "consumer_lag", "millis"),
		"Current approximation of consumer lag for a ConsumerGroup at Topic/Partition",
		[]string{"consumergroup", "topic", "partition"}, labels,
	)

	lagDatapointUsedInterpolation = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "consumer_lag", "interpolation"),
		"Indicates that a consumer group lag estimation used interpolation",
		[]string{"consumergroup", "topic", "partition"}, labels,
	)

	lagDatapointUsedExtrapolation = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "consumer_lag", "extrapolation"),
		"Indicates that a consumer group lag estimation used extrapolation",
		[]string{"consumergroup", "topic", "partition"}, labels,
	)
}

// parseLabels parses the --kafka.labels value, a comma separated list of
// name=value pairs. Only the first "=" separates the name from the value, so
// values may contain "=". Entries without "=" are ignored.
func parseLabels(s string) map[string]string {
	labels := make(map[string]string)
	if s == "" {
		return labels
	}
	for _, label := range strings.Split(s, ",") {
		name, value, ok := strings.Cut(label, "=")
		if ok {
			labels[name] = value
		}
	}
	return labels
}
