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

    api.POST("/rules" , func(c *echo.Context)error{
        req := new(RuleRequest)

        if err := c.Bind(req); err != nil {
            return c.JSON(http.StatusBadRequest, map[string]string{
                "error": "Invalid request format",
            })
        }
        if req.Key == "" || req.Value == "" {
            return c.JSON(http.StatusBadRequest, map[string]string{
                "error": "Key and Value are required",
            })
        }
        err := redis.SetValue("rules", req.Key, req.Value)
        if err != nil {
            return c.JSON(http.StatusInternalServerError, map[string]string{
                "error": "Failed to save rule to Redis",
            })
        }

        return c.JSON(http.StatusCreated, map[string]string{
            "message": "Rule created successfully",
            "key":     req.Key,
        })
    })


    api.GET("/rules", func(c *echo.Context) error { 
        val, err := redis.GetAllValues("rules")
        if err != nil {
            return c.JSON(http.StatusNotFound, map[string]string{"error": err.Error()})
        }

    
        return c.JSON(http.StatusOK, map[string]interface{}{"value": val})
    })

    api.GET("/rules/:key", func(c *echo.Context) error { 
        key := c.Param("key")
        
        val, err := redis.GetValue("rules", key)
        if err != nil {
            return c.JSON(http.StatusNotFound, map[string]string{"error": err.Error()})
        }

        return c.JSON(http.StatusOK, map[string]string{"value": val})
    })
    api.DELETE("/rules/:key" , func(c *echo.Context) error {
        key := c.Param("key")

        err := redis.DeleteValue("rules" , key)
        if err != nil {
            return c.JSON(http.StatusNotFound, map[string]string{"error": err.Error()})
        }
        return c.JSON(http.StatusNoContent , "")
    })
}