// Package uiassets holds the embedded styling for kube-claw's web surfaces, so
// the controller binary stays self-contained (no static-asset volume, no CDN —
// installs may be air-gapped).
//
//   - AppCSS is the admin dashboard stylesheet, served on the admin listener at
//     /ui/static/app.css (behind the admin auth gate) with a content-hash query
//     string for cache-busting.
//   - StandaloneCSS styles the pages that render WITHOUT a dashboard session —
//     the sign-in page and the public one-time secret-intake page. They can't
//     fetch the gated stylesheet, so they inline this small sheet instead.
//   - Mark is a small (96px) copy of the mascot: the sidebar serves it, the
//     standalone pages inline it as a data URI.
//
// Both sheets share one set of design tokens (light + dark via
// prefers-color-scheme); keep them in step when changing colors.
package uiassets

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
)

//go:embed app.css
var appCSS []byte

//go:embed standalone.css
var standaloneCSS string

//go:embed mark.png
var mark []byte

// AppCSS returns the dashboard stylesheet.
func AppCSS() []byte { return appCSS }

// Mark returns the 96px mascot PNG.
func Mark() []byte { return mark }

// StandaloneCSS returns the inline stylesheet for session-less pages. It is a
// compile-time constant asset (never user input), safe to splice into a
// template's source.
func StandaloneCSS() string { return standaloneCSS }

// Version is a short content hash of the dashboard assets, appended as ?v= so a
// new build's CSS is fetched immediately despite the long cache lifetime.
var Version = func() string {
	h := sha256.New()
	h.Write(appCSS)
	h.Write(mark)
	return hex.EncodeToString(h.Sum(nil))[:12]
}()

// MarkDataURI is the mascot as a data: URI, for pages that can't fetch gated
// assets.
var MarkDataURI = "data:image/png;base64," + base64.StdEncoding.EncodeToString(mark)
