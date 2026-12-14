package app

import (
	"context"

	"github.com/gocake-dev/gocake/controller"
)

// HomeController serves the SaaS landing and starter dashboard shell.
type HomeController struct {
	controller.BaseController
	AppName string
}

// Index renders templates/Home/index.html.
func (c *HomeController) Index(_ context.Context) error {
	name := c.AppName
	if name == "" {
		name = "GoCake SaaS"
	}
	c.Set("appName", name)
	return nil
}
