/*
 * BSF Configuration Factory
 */

package factory

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"sync"
	"time"

	"gopkg.in/yaml.v2"

	"github.com/free5gc/bsf/internal/logger"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/nfheartbeat"
)

const (
	BsfDefaultTLSKeyLogPath  = "./log/bsfsslkey.log"
	BsfDefaultConfigPath     = "./config/bsfcfg.yaml"
	BsfExpectedConfigVersion = "1.0.0"

	// Metrics defaults
	BsfMetricsDefaultEnabled   = false
	BsfMetricsDefaultScheme    = "https"
	BsfMetricsDefaultPort      = 9091
	BsfMetricsDefaultNamespace = "free5gc"
	BsfMetricsDefaultKeyPath   = "./cert/bsf.key"
	BsfMetricsDefaultPemPath   = "./cert/bsf.pem"
)

type Config struct {
	Info          *Info          `yaml:"info"`
	Configuration *Configuration `yaml:"configuration"`
	Logger        *Logger        `yaml:"logger"`
	sync.RWMutex
}

type Info struct {
	Version     string `yaml:"version,omitempty"`
	Description string `yaml:"description,omitempty"`
}

type Configuration struct {
	ReadIdleTimeout *time.Duration `yaml:"readIdleTimeout,omitempty" valid:"optional"`
	PingTimeout     *time.Duration `yaml:"pingTimeout,omitempty" valid:"optional"`
	IdleTimeout     *time.Duration `yaml:"idleTimeout,omitempty" valid:"optional"`
	BsfName         string         `yaml:"bsfName,omitempty"`
	Sbi             *Sbi           `yaml:"sbi,omitempty"`
	NrfUri          string         `yaml:"nrfUri,omitempty"`
	NrfCertPem      string         `yaml:"nrfCertPem,omitempty"`
	MongoDB         *MongoDB       `yaml:"mongodb,omitempty"`
	Metrics         *Metrics       `yaml:"metrics,omitempty"`
	// PlmnList advertises the PLMNs served by this BSF. Omission keeps 208/93.
	PlmnList []models.PlmnId `yaml:"plmnList,omitempty"`
	// NfHeartBeatTimer is the fallback heartbeat interval in seconds, from 1 to
	// 3600 as the NRF accepts. The interval the NRF assigns always wins.
	NfHeartBeatTimer int32 `yaml:"nfHeartBeatTimer,omitempty"`
}

type Logger struct {
	Enable       bool   `yaml:"enable" valid:"type(bool)"`
	Level        string `yaml:"level" valid:"required,in(trace|debug|info|warn|error|fatal|panic)"`
	ReportCaller bool   `yaml:"reportCaller" valid:"type(bool)"`
}

type Sbi struct {
	Scheme       string `yaml:"scheme"`
	RegisterIPv4 string `yaml:"registerIPv4,omitempty"`
	RegisterIPv6 string `yaml:"registerIPv6,omitempty"`
	BindingIPv4  string `yaml:"bindingIPv4,omitempty"`
	BindingIPv6  string `yaml:"bindingIPv6,omitempty"`
	Port         int    `yaml:"port,omitempty"`
	Tls          *Tls   `yaml:"tls,omitempty"`
}

type Tls struct {
	Verify bool   `yaml:"verify,omitempty" valid:"type(bool)"`
	Pem    string `yaml:"pem,omitempty"`
	Key    string `yaml:"key,omitempty"`
}

type MongoDB struct {
	Name string `yaml:"name"`
	Url  string `yaml:"url"`
}

type Metrics struct {
	Enable      bool   `yaml:"enable,omitempty"`
	Scheme      string `yaml:"scheme,omitempty"`
	BindingIPv4 string `yaml:"bindingIPv4,omitempty"`
	Port        int    `yaml:"port,omitempty"`
	Namespace   string `yaml:"namespace,omitempty"`
	Tls         *Tls   `yaml:"tls,omitempty"`
}

var BsfConfig *Config

// Metrics configuration helper methods
func (c *Config) AreMetricsEnabled() bool {
	if c.Configuration != nil && c.Configuration.Metrics != nil {
		return c.Configuration.Metrics.Enable
	}
	return BsfMetricsDefaultEnabled
}

func (c *Config) GetMetricsScheme() string {
	if c.Configuration != nil && c.Configuration.Metrics != nil && c.Configuration.Metrics.Scheme != "" {
		return c.Configuration.Metrics.Scheme
	}
	return BsfMetricsDefaultScheme
}

func (c *Config) GetMetricsPort() int {
	if c.Configuration != nil && c.Configuration.Metrics != nil && c.Configuration.Metrics.Port != 0 {
		return c.Configuration.Metrics.Port
	}
	return BsfMetricsDefaultPort
}

func (c *Config) GetMetricsBindingAddr() string {
	ip := "0.0.0.0"
	if c.Configuration != nil && c.Configuration.Metrics != nil && c.Configuration.Metrics.BindingIPv4 != "" {
		ip = c.Configuration.Metrics.BindingIPv4
	}
	port := c.GetMetricsPort()
	return fmt.Sprintf("%s:%d", ip, port)
}

func (c *Config) GetMetricsNamespace() string {
	if c.Configuration != nil && c.Configuration.Metrics != nil && c.Configuration.Metrics.Namespace != "" {
		return c.Configuration.Metrics.Namespace
	}
	return BsfMetricsDefaultNamespace
}

func (c *Config) GetMetricsCertKeyPath() string {
	if c.Configuration != nil && c.Configuration.Metrics != nil &&
		c.Configuration.Metrics.Tls != nil && c.Configuration.Metrics.Tls.Key != "" {
		return c.Configuration.Metrics.Tls.Key
	}
	return BsfMetricsDefaultKeyPath
}

func (c *Config) GetMetricsCertPemPath() string {
	if c.Configuration != nil && c.Configuration.Metrics != nil &&
		c.Configuration.Metrics.Tls != nil && c.Configuration.Metrics.Tls.Pem != "" {
		return c.Configuration.Metrics.Tls.Pem
	}
	return BsfMetricsDefaultPemPath
}

func (c *Config) SetLogEnable(enable bool) {
	c.RWMutex.Lock()
	defer c.RWMutex.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Enable: enable,
			Level:  "info",
		}
	} else {
		c.Logger.Enable = enable
	}
}

func (c *Config) SetLogLevel(level string) {
	c.RWMutex.Lock()
	defer c.RWMutex.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Level: level,
		}
	} else {
		c.Logger.Level = level
	}
}

func (c *Config) SetLogReportCaller(reportCaller bool) {
	c.RWMutex.Lock()
	defer c.RWMutex.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Level:        "info",
			ReportCaller: reportCaller,
		}
	} else {
		c.Logger.ReportCaller = reportCaller
	}
}

func ReadConfig(cfgPath string) (*Config, error) {
	var cfg Config
	if cfgPath == "" {
		cfgPath = BsfDefaultConfigPath
	}

	if content, err := os.ReadFile(cfgPath); err != nil {
		return nil, fmt.Errorf("[Configuration] %s: %+v", cfgPath, err)
	} else {
		logger.CfgLog.Infof("Read config from [%s]", cfgPath)
		if yamlErr := yaml.Unmarshal(content, &cfg); yamlErr != nil {
			return nil, fmt.Errorf("[Configuration] %s: %+v", cfgPath, yamlErr)
		}
	}

	if cfg.Configuration != nil {
		if err := cfg.Configuration.validatePlmnList(); err != nil {
			return nil, fmt.Errorf("[Configuration] %s: %w", cfgPath, err)
		}
	}
	BsfConfig = &cfg
	return BsfConfig, nil
}

var (
	mccPattern = regexp.MustCompile(`^[0-9]{3}$`)
	mncPattern = regexp.MustCompile(`^[0-9]{2,3}$`)
)

func (c *Configuration) validatePlmnList() error {
	if c.PlmnList != nil && len(c.PlmnList) == 0 {
		return fmt.Errorf("configuration.plmnList must not be empty; omit it to use 208/93")
	}
	for i, p := range c.PlmnList {
		if !mccPattern.MatchString(p.Mcc) || !mncPattern.MatchString(p.Mnc) {
			return fmt.Errorf("configuration.plmnList[%d]: mcc must be 3 digits and mnc must be 2 or 3 digits", i)
		}
	}
	return nil
}

// GetPlmnList returns a copy of the NRF registration PLMNs, preserving the legacy default when omitted.
func (c *Config) GetPlmnList() []models.PlmnId {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.PlmnList != nil {
		return slices.Clone(c.Configuration.PlmnList)
	}
	return []models.PlmnId{{Mcc: "208", Mnc: "93"}}
}

func CheckConfigVersion() error {
	currentVersion := BsfConfig.Info.Version
	if currentVersion != BsfExpectedConfigVersion {
		return fmt.Errorf("BSF config version [%s] is not supported; expected config version [%s]",
			currentVersion, BsfExpectedConfigVersion)
	}

	logger.CfgLog.Infof("BSF config version [%s]", currentVersion)

	return nil
}

// GetIdleTimeout returns the HTTP server idle timeout. Omitted values preserve
// the previous 1ms timeout; an explicit zero disables the timeout.
func (c *Config) GetIdleTimeout() time.Duration {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.IdleTimeout == nil {
		return time.Millisecond
	}
	return *c.Configuration.IdleTimeout
}

// GetReadIdleTimeout returns the HTTP/2 client health-check timeout.
func (c *Config) GetReadIdleTimeout() time.Duration {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.ReadIdleTimeout == nil {
		return time.Second
	}
	return *c.Configuration.ReadIdleTimeout
}

// GetPingTimeout returns the HTTP/2 client health-check timeout.
func (c *Config) GetPingTimeout() time.Duration {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.PingTimeout == nil {
		return 2 * time.Second
	}
	return *c.Configuration.PingTimeout
}

// GetTLSVerify controls outgoing SBI server certificate verification.
// Configuration is read before traffic starts; omitted verify retains false.
func (c *Config) GetTLSVerify() bool {
	if c == nil {
		return false
	}
	c.RLock()
	defer c.RUnlock()
	return c.Configuration != nil && c.Configuration.Sbi != nil &&
		c.Configuration.Sbi.Tls != nil && c.Configuration.Sbi.Tls.Verify
}

// GetNfHeartBeatTimer returns the fallback heartbeat interval in seconds. The BSF config is not validated, so a
// value above the NRF maximum is capped here.
func (c *Config) GetNfHeartBeatTimer() int32 {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.NfHeartBeatTimer <= 0 {
		return nfheartbeat.DefaultTimer
	}
	return min(c.Configuration.NfHeartBeatTimer, nfheartbeat.MaxTimer)
}
