/*
 * BSF Context Management
 */

package context

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/free5gc/bsf/internal/db"
	"github.com/free5gc/bsf/internal/logger"
	"github.com/free5gc/bsf/internal/util"
	"github.com/free5gc/bsf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/serviceuri"
)

var (
	bsfContext = BSFContext{}
	BsfSelf    = &bsfContext
)

func init() {
	BsfSelf.Name = "bsf"
	BsfSelf.NfId = uuid.New().String()
	BsfSelf.PcfBindings = make(map[string]*PcfBinding)
	BsfSelf.PcfForUeBindings = make(map[string]*PcfForUeBinding)
	BsfSelf.PcfMbsBindings = make(map[string]*PcfMbsBinding)
	BsfSelf.Subscriptions = make(map[string]*BsfSubscription)
	BsfSelf.mutex = sync.RWMutex{}

	// Initialize lifecycle management defaults
	BsfSelf.DefaultBindingTTL = 24 * time.Hour // 24 hours default TTL
	BsfSelf.CleanupInterval = 10 * time.Minute // Cleanup every 10 minutes
	BsfSelf.MaxInactiveTime = 1 * time.Hour    // Delete if inactive for 1 hour
	BsfSelf.ShutdownChannel = make(chan bool, 1)
}

type BSFContext struct {
	mutex        sync.RWMutex
	NfId         string
	Name         string
	UriScheme    string
	RegisterIPv4 string
	SBIPort      int
	BindingIPv4  string
	NrfUri       string

	NrfCertPem string
	oauthState atomic.Pointer[oauthPolicy]

	store   db.BsfDbOperation
	touchWg sync.WaitGroup

	// BSF Business Logic
	PcfBindings      map[string]*PcfBinding      // bindingId -> PcfBinding
	PcfForUeBindings map[string]*PcfForUeBinding // bindingId -> PcfForUeBinding
	PcfMbsBindings   map[string]*PcfMbsBinding   // bindingId -> PcfMbsBinding
	Subscriptions    map[string]*BsfSubscription // subId -> BsfSubscription

	// Lifecycle management
	DefaultBindingTTL time.Duration  // Default TTL for new bindings
	CleanupInterval   time.Duration  // How often to run cleanup
	MaxInactiveTime   time.Duration  // Max time without access before cleanup
	CleanupTicker     *time.Ticker   // Ticker for periodic cleanup
	ShutdownChannel   chan bool      // Channel for graceful shutdown
	cleanupWg         sync.WaitGroup // WaitGroup for cleanup goroutine
}

type PcfBinding = db.PcfBinding

type PcfForUeBinding struct {
	BindingId           string
	Supi                string
	Gpsi                *string
	PcfForUeFqdn        *string
	PcfForUeIpEndPoints []models.Nrf_NFMgmt_IpEndPoint
	PcfId               *string
	PcfSetId            *string
	BindLevel           *models.Bsf_Mgmt_BindingLevel
	SuppFeat            *string
}

type PcfMbsBinding struct {
	BindingId      string
	MbsSessionId   *models.MbsSessionId
	PcfFqdn        *string
	PcfIpEndPoints []models.Nrf_NFMgmt_IpEndPoint
	PcfId          *string
	PcfSetId       *string
	BindLevel      *models.Bsf_Mgmt_BindingLevel
	RecoveryTime   *time.Time
	SuppFeat       *string
}

type BsfSubscription struct {
	SubId             string
	Events            []models.Bsf_Mgmt_BsfEvent
	NotifUri          string
	NotifCorreId      string
	Supi              string
	Gpsi              *string
	SnssaiDnnPairs    *models.Bsf_Mgmt_SnssaiDnnPair
	AddSnssaiDnnPairs []models.Bsf_Mgmt_SnssaiDnnPair
	SuppFeat          *string
}

func (c *BSFContext) GetSelf() *BSFContext {
	return &bsfContext
}

func InitBsfContext() {
	config := factory.BsfConfig
	if config == nil {
		logger.CtxLog.Error("Config is nil")
		return
	}

	logger.CtxLog.Infof("bsfconfig Info: Version[%s] Description[%s]", config.Info.Version, config.Info.Description)

	configuration := config.Configuration
	if configuration.Sbi == nil {
		logger.CtxLog.Errorln("Configuration needs \"sbi\" value")
		return
	} else {
		BsfSelf.RegisterIPv4 = configuration.Sbi.RegisterIPv4
		BsfSelf.SBIPort = configuration.Sbi.Port
		BsfSelf.BindingIPv4 = configuration.Sbi.BindingIPv4
		BsfSelf.UriScheme = configuration.Sbi.Scheme
		if configuration.Sbi.Tls != nil {
			logger.CtxLog.Infoln("TLS enabled")
		}
	}

	if configuration.NrfUri != "" {
		BsfSelf.NrfUri = configuration.NrfUri
	} else {
		logger.CtxLog.Warn("NRF Uri is empty! BSF will not register to NRF")
	}
}

func (c *BSFContext) SetBindingStore(store db.BsfDbOperation) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.store = store
}

func (c *BSFContext) CloseBindingStore(ctx context.Context) error {
	c.mutex.Lock()
	store := c.store
	c.store = nil
	c.mutex.Unlock()

	// Detaching the store under the same lock prevents new touches from starting.
	c.touchWg.Wait()
	if store != nil {
		return store.Close(ctx)
	}
	return nil
}

func (c *BSFContext) CreatePcfBinding(binding *PcfBinding) (string, error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	query := db.PcfBindingQuery{
		Supi: util.PtrToString(binding.Supi), Gpsi: util.PtrToString(binding.Gpsi), Dnn: binding.Dnn,
		Ipv4Addr: util.PtrToString(binding.Ipv4Addr), Ipv6Prefix: util.PtrToString(binding.Ipv6Prefix),
		MacAddr48: util.PtrToString(binding.MacAddr48), IpDomain: util.PtrToString(binding.IpDomain), Snssai: binding.Snssai,
	}
	existing, err := c.queryPcfBindingsLocked(query)
	if err != nil {
		return "", err
	}
	if slices.ContainsFunc(existing, func(candidate *PcfBinding) bool {
		return sameSnssai(candidate.Snssai, binding.Snssai)
	}) {
		return "", db.ErrAlreadyExists
	}

	bindingID := uuid.New().String()
	binding.BindingId = bindingID
	now := time.Now()
	binding.CreatedTime = now
	binding.LastAccessTime = now
	if binding.ExpiryTime == nil {
		expiry := now.Add(c.DefaultBindingTTL)
		binding.ExpiryTime = &expiry
	}
	binding.IsActive = true

	stored := *binding
	if c.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err = c.store.CreatePcfBinding(ctx, &stored); err != nil {
			return "", err
		}
	}
	c.PcfBindings[bindingID] = &stored
	return bindingID, nil
}

func (c *BSFContext) GetPcfBinding(bindingID string) (*PcfBinding, error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	binding, err := c.getPcfBindingLocked(bindingID)
	if err != nil {
		return nil, err
	}
	updated := *binding
	updated.LastAccessTime = time.Now()
	c.PcfBindings[bindingID] = &updated
	if store := c.store; store != nil {
		lastAccess := updated.LastAccessTime
		c.touchWg.Add(1)
		go func() {
			defer c.touchWg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if touchErr := store.TouchPcfBinding(ctx, bindingID, lastAccess); touchErr != nil {
				logger.CtxLog.Errorf("touch PCF binding %s: %v", bindingID, touchErr)
			}
		}()
	}
	result := updated
	return &result, nil
}

// getPcfBindingLocked requires the context lock.
func (c *BSFContext) getPcfBindingLocked(bindingID string) (*PcfBinding, error) {
	if binding, found := c.PcfBindings[bindingID]; found {
		return binding, nil
	}
	if c.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return c.store.GetPcfBinding(ctx, bindingID)
	}
	return nil, db.ErrNotFound
}

func (c *BSFContext) UpdatePcfBinding(bindingID string, apply func(*PcfBinding)) (*PcfBinding, error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	previous, err := c.getPcfBindingLocked(bindingID)
	if err != nil {
		return nil, err
	}
	updated := *previous
	apply(&updated)
	updated.LastAccessTime = time.Now()
	if c.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err = c.store.UpdatePcfBinding(ctx, previous, &updated); err != nil {
			return nil, err
		}
	}
	c.PcfBindings[bindingID] = &updated
	return &updated, nil
}

func (c *BSFContext) DeletePcfBinding(bindingID string) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.deletePcfBindingLocked(bindingID)
}

func (c *BSFContext) deletePcfBindingLocked(bindingID string) error {
	if c.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := c.store.DeletePcfBinding(ctx, bindingID)
		if err != nil {
			if errors.Is(err, db.ErrNotFound) {
				delete(c.PcfBindings, bindingID)
			}
			return err
		}
	} else if _, found := c.PcfBindings[bindingID]; !found {
		return db.ErrNotFound
	}
	delete(c.PcfBindings, bindingID)
	return nil
}

func (c *BSFContext) LoadPcfBindings(ctx context.Context) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	if c.store == nil {
		return nil
	}
	bindings, err := c.store.ListPcfBindings(ctx, db.PcfBindingQuery{})
	if err != nil {
		return err
	}
	for _, binding := range bindings {
		c.PcfBindings[binding.BindingId] = binding
	}
	return nil
}

// StartCleanupRoutine starts the periodic cleanup of expired and inactive bindings
func (c *BSFContext) StartCleanupRoutine() {
	logger.CtxLog.Infof("Starting PCF binding cleanup routine (interval: %v)", c.CleanupInterval)

	c.CleanupTicker = time.NewTicker(c.CleanupInterval)
	c.cleanupWg.Add(1)

	go func() {
		defer c.cleanupWg.Done()
		for {
			select {
			case <-c.CleanupTicker.C:
				func() {
					defer func() {
						if r := recover(); r != nil {
							logger.CtxLog.Errorf("Panic in cleanup: %v", r)
						}
					}()
					c.CleanupExpiredBindings()
				}()
			case <-c.ShutdownChannel:
				logger.CtxLog.Info("Stopping PCF binding cleanup routine")
				c.CleanupTicker.Stop()
				return
			}
		}
	}()
}

// StopCleanupRoutine stops the cleanup routine and waits for it to exit
func (c *BSFContext) StopCleanupRoutine() {
	if c.CleanupTicker != nil {
		logger.CtxLog.Info("Sending shutdown signal to cleanup routine")

		// Send shutdown signal with timeout
		select {
		case c.ShutdownChannel <- true:
			logger.CtxLog.Debug("Shutdown signal sent successfully")
		case <-time.After(1 * time.Second):
			logger.CtxLog.Warn("Timeout sending shutdown signal, forcing ticker stop")
			c.CleanupTicker.Stop()
		}

		// Wait for cleanup goroutine to exit with timeout
		done := make(chan struct{})
		go func() {
			c.cleanupWg.Wait()
			close(done)
		}()

		select {
		case <-done:
			logger.CtxLog.Info("Cleanup routine stopped successfully")
		case <-time.After(5 * time.Second):
			logger.CtxLog.Warn("Timeout waiting for cleanup routine to stop")
		}
	}
}

// CleanupExpiredBindings removes expired and inactive bindings
func (c *BSFContext) CleanupExpiredBindings() {
	logger.CtxLog.Debug("Running PCF binding cleanup")

	now := time.Now()
	c.removeBindingsMatching(func(binding *PcfBinding) bool {
		return (binding.ExpiryTime != nil && now.After(*binding.ExpiryTime)) ||
			now.Sub(binding.LastAccessTime) > c.MaxInactiveTime
	})
}

// CleanupBySupi removes all bindings for a specific SUPI (when UE deregisters).
func (c *BSFContext) CleanupBySupi(supi string) {
	c.removeBindingsMatching(func(binding *PcfBinding) bool { return binding.Supi != nil && *binding.Supi == supi })
}

// CleanupByPcfId removes all bindings for a specific PCF (when PCF becomes unavailable).
func (c *BSFContext) CleanupByPcfId(pcfId string) {
	c.removeBindingsMatching(func(binding *PcfBinding) bool { return binding.PcfId != nil && *binding.PcfId == pcfId })
}

func (c *BSFContext) removeBindingsMatching(match func(*PcfBinding) bool) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	for id, binding := range c.PcfBindings {
		if match(binding) {
			if err := c.deletePcfBindingLocked(id); err != nil && !errors.Is(err, db.ErrNotFound) {
				logger.CtxLog.Errorf("delete PCF binding %s: %v", id, err)
			}
		}
	}
}

// PCF UE Binding Management
func (c *BSFContext) CreatePcfForUeBinding(binding *PcfForUeBinding) string {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	bindingId := uuid.New().String()
	binding.BindingId = bindingId
	c.PcfForUeBindings[bindingId] = binding

	logger.CtxLog.Debugf("Created PCF UE binding with ID: %s", bindingId)
	return bindingId
}

func (c *BSFContext) GetPcfForUeBinding(bindingId string) (*PcfForUeBinding, bool) {
	c.mutex.RLock()
	defer c.mutex.RUnlock()

	binding, exists := c.PcfForUeBindings[bindingId]
	return binding, exists
}

func (c *BSFContext) UpdatePcfForUeBinding(bindingId string, binding *PcfForUeBinding) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	if _, exists := c.PcfForUeBindings[bindingId]; exists {
		binding.BindingId = bindingId
		c.PcfForUeBindings[bindingId] = binding
		logger.CtxLog.Debugf("Updated PCF UE binding with ID: %s", bindingId)
		return true
	}
	return false
}

func (c *BSFContext) DeletePcfForUeBinding(bindingId string) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	if _, exists := c.PcfForUeBindings[bindingId]; exists {
		delete(c.PcfForUeBindings, bindingId)
		logger.CtxLog.Debugf("Deleted PCF UE binding with ID: %s", bindingId)
		return true
	}
	return false
}

// PCF MBS Binding Management
func (c *BSFContext) CreatePcfMbsBinding(binding *PcfMbsBinding) string {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	bindingId := uuid.New().String()
	binding.BindingId = bindingId
	c.PcfMbsBindings[bindingId] = binding

	logger.CtxLog.Debugf("Created PCF MBS binding with ID: %s", bindingId)
	return bindingId
}

func (c *BSFContext) GetPcfMbsBinding(bindingId string) (*PcfMbsBinding, bool) {
	c.mutex.RLock()
	defer c.mutex.RUnlock()

	binding, exists := c.PcfMbsBindings[bindingId]
	return binding, exists
}

func (c *BSFContext) UpdatePcfMbsBinding(bindingId string, binding *PcfMbsBinding) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	if _, exists := c.PcfMbsBindings[bindingId]; exists {
		binding.BindingId = bindingId
		c.PcfMbsBindings[bindingId] = binding
		logger.CtxLog.Debugf("Updated PCF MBS binding with ID: %s", bindingId)
		return true
	}
	return false
}

func (c *BSFContext) DeletePcfMbsBinding(bindingId string) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	if _, exists := c.PcfMbsBindings[bindingId]; exists {
		delete(c.PcfMbsBindings, bindingId)
		logger.CtxLog.Debugf("Deleted PCF MBS binding with ID: %s", bindingId)
		return true
	}
	return false
}

// Subscription Management
func (c *BSFContext) CreateSubscription(sub *BsfSubscription) string {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	subId := uuid.New().String()
	sub.SubId = subId
	c.Subscriptions[subId] = sub

	logger.CtxLog.Debugf("Created subscription with ID: %s", subId)
	return subId
}

func (c *BSFContext) GetSubscription(subId string) (*BsfSubscription, bool) {
	c.mutex.RLock()
	defer c.mutex.RUnlock()

	sub, exists := c.Subscriptions[subId]
	return sub, exists
}

func (c *BSFContext) UpdateSubscription(subId string, sub *BsfSubscription) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	if _, exists := c.Subscriptions[subId]; exists {
		sub.SubId = subId
		c.Subscriptions[subId] = sub
		logger.CtxLog.Debugf("Updated subscription with ID: %s", subId)
		return true
	}
	return false
}

func (c *BSFContext) DeleteSubscription(subId string) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	if _, exists := c.Subscriptions[subId]; exists {
		delete(c.Subscriptions, subId)
		logger.CtxLog.Debugf("Deleted subscription with ID: %s", subId)
		return true
	}
	return false
}

// Query functions for PCF bindings based on parameters
func (c *BSFContext) QueryPcfBindings(query db.PcfBindingQuery) ([]*PcfBinding, error) {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	bindings, err := c.queryPcfBindingsLocked(query)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(bindings, func(a, b *PcfBinding) int {
		// An omitted SD prefers its exact match before falling back to another SD of the same SST.
		if query.Snssai != nil && query.Snssai.Sd == "" {
			aExact, bExact := sameSnssai(a.Snssai, query.Snssai), sameSnssai(b.Snssai, query.Snssai)
			if aExact != bExact {
				if aExact {
					return -1
				}
				return 1
			}
		}
		return cmp.Compare(a.BindingId, b.BindingId)
	})
	return bindings, nil
}

func sameSnssai(a, b *models.Snssai) bool {
	return a == b || (a != nil && b != nil && a.Sst == b.Sst && a.Sd == b.Sd)
}

func (c *BSFContext) queryPcfBindingsLocked(q db.PcfBindingQuery) ([]*PcfBinding, error) {
	if c.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return c.store.ListPcfBindings(ctx, q)
	}
	var result []*PcfBinding
	for _, binding := range c.PcfBindings {
		if (q.Supi != "" && util.PtrToString(binding.Supi) != q.Supi) ||
			(q.Gpsi != "" && util.PtrToString(binding.Gpsi) != q.Gpsi) ||
			(q.Dnn != "" && binding.Dnn != q.Dnn) ||
			(q.Ipv4Addr != "" && util.PtrToString(binding.Ipv4Addr) != q.Ipv4Addr) ||
			(q.Ipv6Prefix != "" && util.PtrToString(binding.Ipv6Prefix) != q.Ipv6Prefix) ||
			(q.MacAddr48 != "" && util.PtrToString(binding.MacAddr48) != q.MacAddr48) ||
			(q.IpDomain != "" && util.PtrToString(binding.IpDomain) != q.IpDomain) ||
			(q.Snssai != nil && (binding.Snssai == nil || binding.Snssai.Sst != q.Snssai.Sst ||
				(q.Snssai.Sd != "" && binding.Snssai.Sd != q.Snssai.Sd))) {
			continue
		}
		snapshot := *binding
		result = append(result, &snapshot)
	}
	return result, nil
}

func (c *BSFContext) QueryPcfForUeBindings(supi, gpsi string) []*PcfForUeBinding {
	c.mutex.RLock()
	defer c.mutex.RUnlock()

	var result []*PcfForUeBinding

	for _, binding := range c.PcfForUeBindings {
		match := true

		if supi != "" && binding.Supi != supi {
			match = false
		}
		if gpsi != "" && (binding.Gpsi == nil || *binding.Gpsi != gpsi) {
			match = false
		}

		if match {
			result = append(result, binding)
		}
	}

	return result
}

func (c *BSFContext) QueryPcfMbsBindings(mbsSessionId *models.MbsSessionId) []*PcfMbsBinding {
	c.mutex.RLock()
	defer c.mutex.RUnlock()

	var result []*PcfMbsBinding

	for _, binding := range c.PcfMbsBindings {
		if mbsSessionId != nil && binding.MbsSessionId != nil {
			// Compare MBS Session IDs (implementation depends on MbsSessionId structure)
			if mbsSessionIdEquals(binding.MbsSessionId, mbsSessionId) {
				result = append(result, binding)
			}
		}
	}

	return result
}

// Helper functions
func mbsSessionIdEquals(id1, id2 *models.MbsSessionId) bool {
	if id1 == nil && id2 == nil {
		return true
	}
	if id1 == nil || id2 == nil {
		return false
	}
	// This would need to be implemented based on the actual MbsSessionId structure
	// For now, assuming it has a string representation
	return fmt.Sprintf("%v", id1) == fmt.Sprintf("%v", id2)
}

// Get BSF NF Profile
func (c *BSFContext) GetBsfProfile() models.Nrf_NFMgmt_NFProfile {
	addr := serviceuri.NewAddressing(c.RegisterIPv4)
	nfProfile := models.Nrf_NFMgmt_NFProfile{
		NfInstanceId:  c.NfId,
		NfType:        models.Nrf_NFMgmt_NFType_BSF,
		NfStatus:      models.Nrf_NFMgmt_NFStatus_REGISTERED,
		PlmnList:      []models.PlmnId{{Mcc: "208", Mnc: "93"}}, // Default PLMN
		Fqdn:          addr.FQDN,
		Ipv4Addresses: addr.IPv4Addresses,
		Ipv6Addresses: addr.IPv6Addresses,
		NfServices:    []models.Nrf_NFMgmt_NFService{},
	}

	bsfMgmtService := models.Nrf_NFMgmt_NFService{
		ServiceInstanceId: uuid.New().String(),
		ServiceName:       models.Nrf_NFMgmt_ServiceName_NBSF_MANAGEMENT,
		Versions: []models.Nrf_NFMgmt_NFServiceVersion{{
			ApiVersionInUri: "v1",
			ApiFullVersion:  "1.5.0",
		}},
		Scheme:          models.UriScheme(c.UriScheme),
		NfServiceStatus: models.Nrf_NFMgmt_NFServiceStatus_REGISTERED,
		Fqdn:            addr.FQDN,
		IpEndPoints:     addr.IpEndPoints(int32(c.SBIPort)),
	}

	nfProfile.NfServices = append(nfProfile.NfServices, bsfMgmtService)

	return nfProfile
}
