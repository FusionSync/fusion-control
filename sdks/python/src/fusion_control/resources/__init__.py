"""Domain resource sub-clients for fusion-control."""

from fusion_control.resources._base import UNSET
from fusion_control.resources.auth import AsyncAuthResource, AuthResource
from fusion_control.resources.connections import AsyncConnectionsResource, ConnectionsResource
from fusion_control.resources.instances import AsyncInstancesResource, InstancesResource
from fusion_control.resources.nodes import AsyncNodesResource, NodesResource
from fusion_control.resources.policies import AsyncPoliciesResource, PoliciesResource
from fusion_control.resources.relays import AsyncRelaysResource, RelaysResource
from fusion_control.resources.users import AsyncUsersResource, UsersResource

__all__ = [
    "UNSET",
    "AsyncAuthResource",
    "AsyncConnectionsResource",
    "AsyncInstancesResource",
    "AsyncNodesResource",
    "AsyncPoliciesResource",
    "AsyncRelaysResource",
    "AsyncUsersResource",
    "AuthResource",
    "ConnectionsResource",
    "InstancesResource",
    "NodesResource",
    "PoliciesResource",
    "RelaysResource",
    "UsersResource",
]
