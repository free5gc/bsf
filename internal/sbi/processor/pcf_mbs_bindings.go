/*
 * BSF PCF MBS Bindings Processor
 */

package processor

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"

	bsfContext "github.com/free5gc/bsf/internal/context"
	"github.com/free5gc/bsf/internal/logger"
	"github.com/free5gc/bsf/internal/metrics/business"
	"github.com/free5gc/bsf/internal/util"
	"github.com/free5gc/openapi/models"
)

// CreatePCFMbsBinding handles POST /pcf-mbs-bindings
func CreatePCFMbsBinding(c *gin.Context) {
	logger.ProcLog.Infof("Handle CreatePCFMbsBinding")

	var request models.Bsf_Mgmt_PcfMbsBinding
	if err := c.ShouldBindJSON(&request); err != nil {
		problemDetail := models.ProblemDetails{
			Status: http.StatusBadRequest,
			Cause:  "MALFORMED_REQUEST",
		}
		c.JSON(http.StatusBadRequest, problemDetail)
		return
	}

	if request.MbsSessionId == nil {
		c.Header("Content-Type", "application/problem+json")
		c.JSON(http.StatusBadRequest, models.ProblemDetails{
			Status: http.StatusBadRequest,
			Cause:  "MANDATORY_IE_MISSING",
		})
		return
	}

	// Convert to internal representation
	binding := &bsfContext.PcfMbsBinding{
		MbsSessionId:   request.MbsSessionId,
		PcfFqdn:        util.StringToPtr(request.PcfFqdn),
		PcfIpEndPoints: request.PcfIpEndPoints,
		PcfId:          util.StringToPtr(request.PcfId),
		PcfSetId:       util.StringToPtr(request.PcfSetId),
		BindLevel:      &request.BindLevel,
		SuppFeat:       util.StringToPtr(request.SuppFeat),
	}

	if request.RecoveryTime != nil {
		binding.RecoveryTime = request.RecoveryTime
	}

	// TS 29.521 section 4.2.2.4 requires the registered PCF's contact details on conflict.
	bindingId, existing := bsfContext.BsfSelf.CreatePcfMbsBinding(binding)
	if existing != nil {
		c.Header("Content-Type", "application/problem+json")
		c.JSON(http.StatusForbidden, models.Bsf_Mgmt_MbsExtProblemDetails{
			Status:         http.StatusForbidden,
			Cause:          "EXISTING_BINDING_INFO_FOUND",
			PcfFqdn:        util.PtrToString(existing.PcfFqdn),
			PcfIpEndPoints: existing.PcfIpEndPoints,
		})
		return
	}

	// Update metrics
	business.IncrPCFBindingGauge(business.PCF_MBS_BINDING_TYPE_VALUE)
	business.IncrPCFBindingEventCounter(
		business.PCF_MBS_BINDING_TYPE_VALUE,
		business.BINDING_EVENT_CREATE_VALUE,
		business.RESULT_SUCCESS_VALUE,
	)

	// Convert back to response format
	response := models.Bsf_Mgmt_PcfMbsBinding{
		MbsSessionId:   binding.MbsSessionId,
		PcfFqdn:        util.PtrToString(binding.PcfFqdn),
		PcfIpEndPoints: binding.PcfIpEndPoints,
		PcfId:          util.PtrToString(binding.PcfId),
		PcfSetId:       util.PtrToString(binding.PcfSetId),
		BindLevel:      (*binding.BindLevel),
		SuppFeat:       util.PtrToString(binding.SuppFeat),
	}

	if binding.RecoveryTime != nil {
		response.RecoveryTime = binding.RecoveryTime
	}

	locationHeader := "/nbsf-management/v1/pcf-mbs-bindings/" + bindingId
	c.Header("Location", locationHeader)
	c.JSON(http.StatusCreated, response)
}

// GetPCFMbsBinding handles GET /pcf-mbs-bindings
func GetPCFMbsBinding(c *gin.Context) {
	logger.ProcLog.Infof("Handle GetPCFMbsBinding")

	// Extract query parameters - MBS Session ID is required
	mbsSessionIdParam := c.Query("mbs-session-id")
	if mbsSessionIdParam == "" {
		problemDetail := models.ProblemDetails{
			Status: http.StatusBadRequest,
			Cause:  "MISSING_REQUIRED_PARAMETER",
		}
		c.JSON(http.StatusBadRequest, problemDetail)
		return
	}

	var mbsSessionId *models.MbsSessionId
	if err := json.Unmarshal([]byte(mbsSessionIdParam), &mbsSessionId); err != nil {
		problemDetail := models.ProblemDetails{
			Status: http.StatusBadRequest,
			Cause:  "MALFORMED_REQUEST",
		}
		c.JSON(http.StatusBadRequest, problemDetail)
		return
	}

	// Query bindings
	bindings := bsfContext.BsfSelf.QueryPcfMbsBindings(mbsSessionId)

	// Update metrics
	if len(bindings) > 0 {
		business.IncrPCFBindingEventCounter(
			business.PCF_MBS_BINDING_TYPE_VALUE,
			business.BINDING_EVENT_QUERY_VALUE,
			business.RESULT_SUCCESS_VALUE,
		)
	} else {
		business.IncrPCFBindingEventCounter(
			business.PCF_MBS_BINDING_TYPE_VALUE,
			business.BINDING_EVENT_QUERY_VALUE,
			business.RESULT_FAILURE_VALUE,
		)
	}

	if len(bindings) == 0 {
		c.JSON(http.StatusOK, []models.Bsf_Mgmt_PcfMbsBinding{})
		return
	}

	// Convert to response format
	var response []models.Bsf_Mgmt_PcfMbsBinding
	for _, binding := range bindings {
		mbsBinding := models.Bsf_Mgmt_PcfMbsBinding{
			MbsSessionId:   binding.MbsSessionId,
			PcfFqdn:        util.PtrToString(binding.PcfFqdn),
			PcfIpEndPoints: binding.PcfIpEndPoints,
			PcfId:          util.PtrToString(binding.PcfId),
			PcfSetId:       util.PtrToString(binding.PcfSetId),
			BindLevel:      (*binding.BindLevel),
			SuppFeat:       util.PtrToString(binding.SuppFeat),
		}

		if binding.RecoveryTime != nil {
			mbsBinding.RecoveryTime = binding.RecoveryTime
		}

		response = append(response, mbsBinding)
	}

	c.JSON(http.StatusOK, response)
}

// ModifyIndPCFMbsBinding handles PATCH /pcf-mbs-bindings/{bindingId}
func ModifyIndPCFMbsBinding(c *gin.Context) {
	logger.ProcLog.Infof("Handle ModifyIndPCFMbsBinding")

	bindingId := c.Param("bindingId")

	var patchRequest models.Bsf_Mgmt_PcfMbsBindingPatch
	if err := c.ShouldBindJSON(&patchRequest); err != nil {
		problemDetail := models.ProblemDetails{
			Status: http.StatusBadRequest,
			Cause:  "MALFORMED_REQUEST",
		}
		c.JSON(http.StatusBadRequest, problemDetail)
		return
	}

	binding, exists := bsfContext.BsfSelf.GetPcfMbsBinding(bindingId)
	if !exists {
		business.IncrPCFBindingEventCounter(
			business.PCF_MBS_BINDING_TYPE_VALUE,
			business.BINDING_EVENT_UPDATE_VALUE,
			business.RESULT_FAILURE_VALUE,
		)
		problemDetail := models.ProblemDetails{
			Status: http.StatusNotFound,
			Cause:  "RESOURCE_NOT_FOUND",
		}
		c.JSON(http.StatusNotFound, problemDetail)
		return
	}

	// Apply patch
	if patchRequest.PcfFqdn != "" {
		binding.PcfFqdn = util.StringToPtr(patchRequest.PcfFqdn)
	}
	if patchRequest.PcfIpEndPoints != nil {
		binding.PcfIpEndPoints = patchRequest.PcfIpEndPoints
	}
	if patchRequest.PcfId != "" {
		binding.PcfId = util.StringToPtr(patchRequest.PcfId)
	}

	// Update binding
	bsfContext.BsfSelf.UpdatePcfMbsBinding(bindingId, binding)

	// Update metrics
	business.IncrPCFBindingEventCounter(
		business.PCF_MBS_BINDING_TYPE_VALUE,
		business.BINDING_EVENT_UPDATE_VALUE,
		business.RESULT_SUCCESS_VALUE,
	)

	// Return updated binding
	response := models.Bsf_Mgmt_PcfMbsBinding{
		MbsSessionId:   binding.MbsSessionId,
		PcfFqdn:        util.PtrToString(binding.PcfFqdn),
		PcfIpEndPoints: binding.PcfIpEndPoints,
		PcfId:          util.PtrToString(binding.PcfId),
		PcfSetId:       util.PtrToString(binding.PcfSetId),
		BindLevel:      (*binding.BindLevel),
		SuppFeat:       util.PtrToString(binding.SuppFeat),
	}

	if binding.RecoveryTime != nil {
		response.RecoveryTime = binding.RecoveryTime
	}

	c.JSON(http.StatusOK, response)
}

// DeleteIndPCFMbsBinding handles DELETE /pcf-mbs-bindings/{bindingId}
func DeleteIndPCFMbsBinding(c *gin.Context) {
	logger.ProcLog.Infof("Handle DeleteIndPCFMbsBinding")

	bindingId := c.Param("bindingId")

	if bsfContext.BsfSelf.DeletePcfMbsBinding(bindingId) {
		// Update metrics
		business.DecrPCFBindingGauge(business.PCF_MBS_BINDING_TYPE_VALUE)
		business.IncrPCFBindingEventCounter(
			business.PCF_MBS_BINDING_TYPE_VALUE,
			business.BINDING_EVENT_DELETE_VALUE,
			business.RESULT_SUCCESS_VALUE,
		)
		c.Status(http.StatusNoContent)
	} else {
		business.IncrPCFBindingEventCounter(
			business.PCF_MBS_BINDING_TYPE_VALUE,
			business.BINDING_EVENT_DELETE_VALUE,
			business.RESULT_FAILURE_VALUE,
		)
		problemDetail := models.ProblemDetails{
			Status: http.StatusNotFound,
			Cause:  "RESOURCE_NOT_FOUND",
		}
		c.JSON(http.StatusNotFound, problemDetail)
	}
}
