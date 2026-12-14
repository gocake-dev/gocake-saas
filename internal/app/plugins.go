// Package app wires the GoCake SaaS application shell, middleware pipeline,
// extractable plugin runners, background jobs, mailer, realtime hub, and CLI.
package app

import (
	"fmt"
	"io/fs"

	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/core"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/migrations"
	"github.com/gocake-dev/gocake/realtime"
	"github.com/gocake-dev/gocake/view"
)

// MigrationsPlugin is implemented by core.Plugin implementations that
// contribute schema migrations to the application's migration source.
type MigrationsPlugin interface {
	core.Plugin
	RegisterMigrations(src *migrations.Source)
}

// TemplatesPlugin is implemented by core.Plugin implementations that embed
// their own HTML templates registered via Templates.AddPluginTemplates.
type TemplatesPlugin interface {
	core.Plugin
	Templates() (name string, fsys fs.FS)
}

// ControllersPlugin is implemented by core.Plugin implementations that register
// HTTP controllers in the application's controller factory.
type ControllersPlugin interface {
	core.Plugin
	RegisterControllers(factory *controller.Factory)
}

// JobsPlugin is implemented by core.Plugin implementations that register
// background job handlers or recurring cron schedules.
type JobsPlugin interface {
	core.Plugin
	RegisterJobs(q *jobs.Queue, reg *jobs.Registry, sched *jobs.Scheduler) error
}

// RealtimePlugin is implemented by core.Plugin implementations that subscribe
// to or attach handlers on the shared realtime pub/sub hub.
type RealtimePlugin interface {
	core.Plugin
	RegisterRealtime(hub *realtime.Hub) error
}

// PluginMigrations runs RegisterMigrations for every plugin whose bootstrap
// hook is enabled.
func PluginMigrations(plugins *core.PluginCollection, src *migrations.Source) *migrations.Source {
	if plugins == nil || src == nil {
		return src
	}
	for p := range plugins.With(core.HookBootstrap) {
		if mp, ok := p.(MigrationsPlugin); ok {
			mp.RegisterMigrations(src)
		}
	}
	return src
}

// PluginTemplates registers embedded template file systems for every plugin
// whose bootstrap hook is enabled.
func PluginTemplates(plugins *core.PluginCollection, tmpl *view.Templates) *view.Templates {
	if plugins == nil || tmpl == nil {
		return tmpl
	}
	for p := range plugins.With(core.HookBootstrap) {
		if tp, ok := p.(TemplatesPlugin); ok {
			if name, fsys := tp.Templates(); name != "" && fsys != nil {
				tmpl.AddPluginTemplates(name, fsys)
			}
		}
	}
	return tmpl
}

// PluginControllers runs RegisterControllers for every plugin whose bootstrap
// hook is enabled.
func PluginControllers(plugins *core.PluginCollection, factory *controller.Factory) *controller.Factory {
	if plugins == nil || factory == nil {
		return factory
	}
	for p := range plugins.With(core.HookBootstrap) {
		if cp, ok := p.(ControllersPlugin); ok {
			cp.RegisterControllers(factory)
		}
	}
	return factory
}

// PluginJobs runs RegisterJobs for every plugin whose jobs hook is enabled.
func PluginJobs(plugins *core.PluginCollection, q *jobs.Queue, reg *jobs.Registry, sched *jobs.Scheduler) error {
	if plugins == nil {
		return nil
	}
	for p := range plugins.With(core.HookJobs) {
		if jp, ok := p.(JobsPlugin); ok {
			if err := jp.RegisterJobs(q, reg, sched); err != nil {
				return fmt.Errorf("plugin %s: jobs: %w", p.Name(), err)
			}
		}
	}
	return nil
}

// PluginRealtime runs RegisterRealtime for every plugin whose realtime hook is enabled.
func PluginRealtime(plugins *core.PluginCollection, hub *realtime.Hub) error {
	if plugins == nil || hub == nil {
		return nil
	}
	for p := range plugins.With(core.HookRealtime) {
		if rp, ok := p.(RealtimePlugin); ok {
			if err := rp.RegisterRealtime(hub); err != nil {
				return fmt.Errorf("plugin %s: realtime: %w", p.Name(), err)
			}
		}
	}
	return nil
}
