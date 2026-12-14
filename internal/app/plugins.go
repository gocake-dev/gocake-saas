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
	"github.com/gocake-dev/gocake/routing"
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

// forEachPluginHook iterates enabled plugins for hook in registration order,
// skipping plugins already marked in seen (when non-nil) and marking each
// plugin in seen after fn succeeds.
func forEachPluginHook(plugins *core.PluginCollection, hook core.Hook, seen map[string]bool, fn func(core.Plugin) error) error {
	if plugins == nil {
		return nil
	}
	for p := range plugins.With(hook) {
		name := p.Name()
		if seen != nil && seen[name] {
			continue
		}
		if err := fn(p); err != nil {
			return err
		}
		if seen != nil {
			seen[name] = true
		}
	}
	return nil
}

// PluginMigrations runs RegisterMigrations for every plugin whose bootstrap
// hook is enabled.
func PluginMigrations(plugins *core.PluginCollection, src *migrations.Source) *migrations.Source {
	return pluginMigrations(plugins, src, nil)
}

func pluginMigrations(plugins *core.PluginCollection, src *migrations.Source, seen map[string]bool) *migrations.Source {
	if src == nil {
		return src
	}
	_ = forEachPluginHook(plugins, core.HookBootstrap, seen, func(p core.Plugin) error {
		if mp, ok := p.(MigrationsPlugin); ok {
			mp.RegisterMigrations(src)
		}
		return nil
	})
	return src
}

// PluginTemplates registers embedded template file systems for every plugin
// whose bootstrap hook is enabled.
func PluginTemplates(plugins *core.PluginCollection, tmpl *view.Templates) *view.Templates {
	return pluginTemplates(plugins, tmpl, nil)
}

func pluginTemplates(plugins *core.PluginCollection, tmpl *view.Templates, seen map[string]bool) *view.Templates {
	if tmpl == nil {
		return tmpl
	}
	_ = forEachPluginHook(plugins, core.HookBootstrap, seen, func(p core.Plugin) error {
		if tp, ok := p.(TemplatesPlugin); ok {
			if name, fsys := tp.Templates(); name != "" && fsys != nil {
				tmpl.AddPluginTemplates(name, fsys)
			}
		}
		return nil
	})
	return tmpl
}

// PluginControllers runs RegisterControllers for every plugin whose bootstrap
// hook is enabled.
func PluginControllers(plugins *core.PluginCollection, factory *controller.Factory) *controller.Factory {
	return pluginControllers(plugins, factory, nil)
}

func pluginControllers(plugins *core.PluginCollection, factory *controller.Factory, seen map[string]bool) *controller.Factory {
	if factory == nil {
		return factory
	}
	_ = forEachPluginHook(plugins, core.HookBootstrap, seen, func(p core.Plugin) error {
		if cp, ok := p.(ControllersPlugin); ok {
			cp.RegisterControllers(factory)
		}
		return nil
	})
	return factory
}

func pluginRoutes(plugins *core.PluginCollection, routes *routing.RouteBuilder, seen map[string]bool) *routing.RouteBuilder {
	if routes == nil {
		return routes
	}
	_ = forEachPluginHook(plugins, core.HookRoutes, seen, func(p core.Plugin) error {
		if rp, ok := p.(routing.RoutesPlugin); ok {
			rp.Routes(routes)
		}
		return nil
	})
	return routes
}

// PluginJobs runs RegisterJobs for every plugin whose jobs hook is enabled.
func PluginJobs(plugins *core.PluginCollection, q *jobs.Queue, reg *jobs.Registry, sched *jobs.Scheduler) error {
	return pluginJobs(plugins, q, reg, sched, nil)
}

func pluginJobs(plugins *core.PluginCollection, q *jobs.Queue, reg *jobs.Registry, sched *jobs.Scheduler, seen map[string]bool) error {
	return forEachPluginHook(plugins, core.HookJobs, seen, func(p core.Plugin) error {
		if jp, ok := p.(JobsPlugin); ok {
			if err := jp.RegisterJobs(q, reg, sched); err != nil {
				return fmt.Errorf("plugin %s: jobs: %w", p.Name(), err)
			}
		}
		return nil
	})
}

// PluginRealtime runs RegisterRealtime for every plugin whose realtime hook is enabled.
func PluginRealtime(plugins *core.PluginCollection, hub *realtime.Hub) error {
	return pluginRealtime(plugins, hub, nil)
}

func pluginRealtime(plugins *core.PluginCollection, hub *realtime.Hub, seen map[string]bool) error {
	if hub == nil {
		return nil
	}
	return forEachPluginHook(plugins, core.HookRealtime, seen, func(p core.Plugin) error {
		if rp, ok := p.(RealtimePlugin); ok {
			if err := rp.RegisterRealtime(hub); err != nil {
				return fmt.Errorf("plugin %s: realtime: %w", p.Name(), err)
			}
		}
		return nil
	})
}
