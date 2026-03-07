package main

import (
	rh "control.plane.service/internals/redis_handler"
	"control.plane.service/routes"
	"github.com/go-redis/redis/v8"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
)

func main() {
    e := echo.New()
    
    rdb := redis.NewClient(&redis.Options{
        Addr:     "localhost:6379",
        Password: "",
        DB:       0,
    })

    redisSvc := rh.NewHandler(rdb)

    routes.SetupAPIRoutes(e, redisSvc)
    routes.SetupUIRoutes(e)

    e.Use(middleware.RequestLogger())
    e.Use(middleware.Recover())   

    if err := e.Start(":1323"); err != nil {
        e.Logger.Error("failed to start server", "error", err)
    }
}