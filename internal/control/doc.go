// Package control contains the internal packages of harness-control, the Layer 1
// connectivity control plane.
//
// Layering (lower layers MUST NOT import higher layers):
//
//	L4  api, console           Gin HTTP routers, middleware, embedded /console SPA
//	L3  mesh, policy, ice      node registry, signaling dispatch, policy engine, DERP/ICE
//	L2  auth, signal           JWT/pairing auth, gorilla/websocket signaling hub
//	L1  store, lease, config,  PostgreSQL/SQLite persistence, Redis/memory presence,
//	    i18n                   configuration loading, localized message catalogs
//	L0  internal/pkg/**,       clock, lifecycle, public wire/SDK contracts
//	    pkg/sdk/**
//
// External applications embed harness-control via pkg/server and MUST NOT import
// internal/control/** directly.
package control
