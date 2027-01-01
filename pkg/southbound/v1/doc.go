// Package southboundv1 defines the versioned southbound executor protocol owned by
// harness-control and implemented by out-of-process compute executors (such as
// harness-supervisor).
//
// The contract is strictly domain-agnostic: logical mount kinds (app-home, workspace,
// cache, shared) are mapped to concrete in-slot filesystem paths by each executor's
// own runtime profile.
package southboundv1
