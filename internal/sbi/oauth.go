package sbi

import (
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	bsfContext "github.com/free5gc/bsf/internal/context"
)

func authorizeManagement(bsf *bsfContext.BSFContext) gin.HandlerFunc {
	return func(c *gin.Context) {
		headers := c.Request.Header.Values("Authorization")
		header := c.GetHeader("Authorization")
		required, err := bsf.ManagementAuthorization(header)
		if !required || (err == nil && len(headers) == 1) {
			c.Next()
			return
		}
		host := net.JoinHostPort(bsf.RegisterIPv4, strconv.Itoa(bsf.SBIPort))
		challenge := "Bearer realm=" + strconv.Quote(bsf.UriScheme+"://"+host+"/nbsf-management/v1")
		status := http.StatusUnauthorized
		fields := strings.Fields(header)
		switch {
		case len(headers) > 1:
			status = http.StatusBadRequest
			challenge += `, error="invalid_request"`
		case len(fields) == 0 || !strings.EqualFold(fields[0], "Bearer"):
			// Only advertise the supported scheme (RFC 6750 section 3.1).
		case err != nil && err.Error() == "OAuth scope verification failed: insufficient permissions":
			// The pinned verifier has already validated the signature, issuer, expiry and audience.
			status = http.StatusForbidden
			challenge += `, error="insufficient_scope", scope="nbsf-management"`
		default:
			challenge += `, error="invalid_token"`
		}
		c.Header("WWW-Authenticate", challenge)
		c.AbortWithStatus(status)
	}
}
