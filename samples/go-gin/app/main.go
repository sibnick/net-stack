package main

import (
	"os"

	"github.com/gin-gonic/gin"
)

func main() {
	gin.SetMode(gin.ReleaseMode)

	r := gin.New()

	r.GET("/", func(c *gin.Context) {
		c.Writer.Write([]byte(""))
	})

	r.GET("/user/:name", func(c *gin.Context) {
		name := c.Params.ByName("name")
		c.Writer.Write([]byte(name))
	})

	r.POST("/user", func(c *gin.Context) {
		c.Writer.Write([]byte(""))
	})

	addr := ":3000"
	if p := os.Getenv("PORT"); p != "" {
		addr = ":" + p
	}
	if err := r.Run(addr); err != nil {
		panic(err)
	}
}
