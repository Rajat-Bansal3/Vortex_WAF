package routes

import (
	"net/http"

	rh "control.plane.service/internals/redis_handler"
	"github.com/labstack/echo/v5"
)


type RuleRequest struct {
    Key   string `json:"key"`
    Value string `json:"value"`
}

func SetupAPIRoutes(e *echo.Echo , redis *rh.Handler){
    api := e.Group("/api")

    api.POST("/rules", func(c *echo.Context) error {
        req := new(RuleRequest)
        if err := c.Bind(req); err != nil {
            return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid format"})
        }
        err := redis.SetValue("rules", req.Key, req.Value)
        if err != nil {
            return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
        }
        return c.JSON(http.StatusCreated, req)
    })

    api.GET("/rules", func(c *echo.Context) error {
        val, err := redis.GetAllValues("rules")
        if err != nil {
            return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
        }
        return c.JSON(http.StatusOK, val)
    })

    api.GET("/rules/:key", func(c *echo.Context) error {
        key := c.Param("key")
        val, err := redis.GetValue("rules", key)
        if err != nil {
            return c.JSON(http.StatusNotFound, map[string]string{"error": err.Error()})
        }
        return c.JSON(http.StatusOK, map[string]string{"value": val})
    })

    api.PUT("/rules/bulk", func(c *echo.Context) error {
        var req struct {
            Patterns []interface{} `json:"patterns"`
        }
        if err := c.Bind(&req); err != nil {
            return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid patterns array"})
        }

        err := redis.SetNewPatterns("rules", req.Patterns)
        if err != nil {
            return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
        }
        return c.JSON(http.StatusOK, map[string]string{"message": "Patterns reset successfully"})
    })

}