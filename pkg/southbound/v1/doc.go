// Package southboundv1 defines the versioned southbound executor protocol owned by
// fusion-control and implemented by out-of-process compute executors (such as
// fusion-supervisor).
//
// The contract is strictly domain-agnostic: logical mount kinds (app-home, workspace,
// cache, shared) are mapped to concrete in-slot filesystem paths by each executor's
// own runtime profile.
package southboundv1
