package processor

import (
	"github.com/gin-gonic/gin"

	"github.com/free5gc/openapi/models"
)

// respondProblemDetails writes problem as the response body with the
// application/problem+json media type (3GPP TS 29.501 clause 4.8.2).
func respondProblemDetails(c *gin.Context, problem models.ProblemDetails) {
	c.Header("Content-Type", "application/problem+json")
	c.JSON(int(problem.Status), problem)
}
