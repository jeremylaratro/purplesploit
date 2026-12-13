"""
Attack Graph Visualization Module.

Provides live visualization of attack paths, showing relationships between
hosts, services, credentials, and vulnerabilities in a penetration test.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable
from datetime import datetime
import csv
import io
import json
import hashlib


class NodeType(Enum):
    """Types of nodes in the attack graph."""
    HOST = "host"
    SERVICE = "service"
    CREDENTIAL = "credential"
    VULNERABILITY = "vulnerability"
    SHARE = "share"
    USER = "user"
    GROUP = "group"
    DOMAIN = "domain"
    SESSION = "session"
    COMPUTER = "computer"
    IDENTITY = "identity"
    ROLE = "role"
    POLICY = "policy"
    RESOURCE = "resource"
    TENANT = "tenant"


class EdgeType(Enum):
    """Types of edges connecting nodes."""
    HAS_SERVICE = "has_service"          # Host → Service
    HAS_VULNERABILITY = "has_vulnerability"  # Service → Vulnerability
    EXPLOITED_BY = "exploited_by"        # Vulnerability → Credential
    AUTHENTICATES_TO = "authenticates_to"  # Credential → Host/Service
    MEMBER_OF = "member_of"              # User → Group
    HAS_ACCESS = "has_access"            # Credential → Share
    LATERAL_MOVE = "lateral_move"        # Host → Host
    CONTAINS = "contains"                # Domain → Host/User
    PIVOTS_TO = "pivots_to"              # Session → Host
    DISCOVERED_VIA = "discovered_via"    # Node → Node (discovery path)
    HAS_SESSION = "has_session"          # Computer/host → User (BloodHound direction)
    SESSION_ON = "session_on"            # Session → Computer/host
    SESSION_USER = "session_user"        # Session → User
    ADMIN_TO = "admin_to"                # Principal → Computer/host
    ACL_RIGHT = "acl_right"              # Principal → AD object; acl_entries names rights
    TRUSTED_BY = "trusted_by"            # Trusted domain → Trusting domain
    IDENTIFIES = "identifies"            # Credential/identity → User
    ASSUMES = "assumes"                  # Identity → Role
    HAS_PERMISSION = "has_permission"    # Identity/role → Policy/resource
    EXPOSED_TO = "exposed_to"            # Resource → Network/principal
    FEDERATES_WITH = "federates_with"    # Tenant/identity provider → peer
    OWNS = "owns"                        # Tenant/account → resource
    APPLIES_TO = "applies_to"            # Policy/role assignment → resource
    REFERENCES = "references"            # Resource → referenced object
    RUNS_ON = "runs_on"                  # Workload/container → node/runtime
    USES_IMAGE = "uses_image"            # Workload/container → image
    ROUTES_TO = "routes_to"              # Route/ingress → service/workload
    # --- Active Directory escalation edges (BloodHound CE valid_edges taxonomy) ---
    # Distinct from the generic ACL_RIGHT so S2's transition catalog can reason over
    # each with its own prerequisites/effect. Structural edges (MEMBER_OF, CONTAINS,
    # GP_LINK, HAS_SID_HISTORY) propagate entitlement at zero exploit cost.
    GP_LINK = "gp_link"                  # GPO → OU/domain (policy application scope)
    HAS_SID_HISTORY = "has_sid_history"  # Principal → principal (SID history carries rights)
    OWNS_OBJECT = "owns_object"          # Principal → AD object (owner ⇒ can write DACL)
    WRITE_SPN = "write_spn"              # Principal → user (set SPN ⇒ targeted kerberoast)
    ADD_SELF = "add_self"                # Principal → group (add only the acting identity)
    READ_LAPS_PASSWORD = "read_laps_password"      # Principal → computer (local-admin pw)
    READ_GMSA_PASSWORD = "read_gmsa_password"      # Principal → gMSA (managed pw)
    DUMP_SMSA_PASSWORD = "dump_smsa_password"      # Principal → sMSA
    ADMIN_TO_HOST = "admin_to_host"      # Principal → computer (local admin; host access)
    CAN_RDP = "can_rdp"                  # Principal → computer (RDP)
    CAN_PSREMOTE = "can_psremote"        # Principal → computer (WinRM)
    EXECUTE_DCOM = "execute_dcom"        # Principal → computer (DCOM)
    SQL_ADMIN = "sql_admin"              # Principal → computer (MSSQL sysadmin)
    ALLOWED_TO_ACT = "allowed_to_act"            # Principal → computer (RBCD already configured)
    ADD_ALLOWED_TO_ACT = "add_allowed_to_act"    # Principal → computer (can configure RBCD)
    ALLOWED_TO_DELEGATE = "allowed_to_delegate"  # Principal → computer (constrained delegation)
    DC_SYNC = "dc_sync"                  # Principal → domain (derived: GetChanges ∧ GetChangesAll)
    ADCS_ENROLL = "adcs_enroll"          # Principal → cert template (enrollment right)
    PUBLISHED_TO = "published_to"        # Cert template → CA (template published on CA)
    COERCE_TO = "coerce_to"              # Principal/listener → computer (coercion reachability)


class NodeStatus(Enum):
    """Status of nodes in the graph."""
    DISCOVERED = "discovered"
    SCANNED = "scanned"
    COMPROMISED = "compromised"
    PIVOT = "pivot"
    TARGET = "target"
    DOMAIN_ADMIN = "domain_admin"


# TARGET is a discovery priority, below evidence of access or compromise.
STATUS_ORDER = {
    NodeStatus.DISCOVERED: 0, NodeStatus.TARGET: 1, NodeStatus.SCANNED: 2,
    NodeStatus.COMPROMISED: 3, NodeStatus.PIVOT: 4, NodeStatus.DOMAIN_ADMIN: 5,
}
SEVERITY_ORDER = {"unknown": -1, "info": 0, "informational": 0,
                  "low": 1, "medium": 2, "high": 3, "critical": 4}


def _merge_properties(existing: dict, incoming: dict) -> None:
    """Merge evidence without dropping provenance or lowering severity."""
    for key, value in incoming.items():
        if key in {"source_observation_ids", "source_execution_ids", "source_records",
                   "acl_entries"}:
            values = list(existing.get(key, []))
            for item in value:
                if item not in values:
                    values.append(item)
            existing[key] = values
        elif key == "severity" and key in existing:
            if SEVERITY_ORDER.get(str(value).lower(), -1) > SEVERITY_ORDER.get(str(existing[key]).lower(), -1):
                existing[key] = value
        else:
            existing[key] = value


@dataclass
class GraphNode:
    """A node in the attack graph."""
    id: str
    node_type: NodeType
    label: str
    status: NodeStatus = NodeStatus.DISCOVERED
    properties: dict = field(default_factory=dict)
    metadata: dict = field(default_factory=dict)
    discovered_at: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "type": self.node_type.value,
            "label": self.label,
            "status": self.status.value,
            "properties": self.properties,
            "metadata": self.metadata,
            "discovered_at": self.discovered_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "GraphNode":
        """Create from dictionary."""
        return cls(
            id=data["id"],
            node_type=NodeType(data["type"]),
            label=data["label"],
            status=NodeStatus(data.get("status", "discovered")),
            properties=data.get("properties", {}),
            metadata=data.get("metadata", {}),
            discovered_at=datetime.fromisoformat(data["discovered_at"]) if "discovered_at" in data else datetime.now(),
        )


@dataclass
class GraphEdge:
    """An edge connecting nodes in the attack graph."""
    id: str
    source_id: str
    target_id: str
    edge_type: EdgeType
    label: str = ""
    weight: float = 1.0
    properties: dict = field(default_factory=dict)
    created_at: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "source": self.source_id,
            "target": self.target_id,
            "type": self.edge_type.value,
            "label": self.label,
            "weight": self.weight,
            "properties": self.properties,
            "created_at": self.created_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "GraphEdge":
        """Create from dictionary."""
        return cls(
            id=data["id"],
            source_id=data["source"],
            target_id=data["target"],
            edge_type=EdgeType(data["type"]),
            label=data.get("label", ""),
            weight=data.get("weight", 1.0),
            properties=data.get("properties", {}),
            created_at=datetime.fromisoformat(data["created_at"]) if "created_at" in data else datetime.now(),
        )


@dataclass
class AttackPath:
    """Represents a complete attack path through the graph."""
    id: str
    nodes: list[str] = field(default_factory=list)
    edges: list[str] = field(default_factory=list)
    risk_score: float = 0.0
    description: str = ""
    techniques: list[str] = field(default_factory=list)  # MITRE ATT&CK IDs

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "nodes": self.nodes,
            "edges": self.edges,
            "risk_score": self.risk_score,
            "description": self.description,
            "techniques": self.techniques,
        }


class AttackGraph:
    """
    Live attack graph for visualizing penetration test progress.

    Maintains a graph of hosts, services, credentials, and vulnerabilities,
    tracking how they relate and showing potential attack paths.
    """

    def __init__(self):
        """Initialize empty attack graph."""
        self.nodes: dict[str, GraphNode] = {}
        self.edges: dict[str, GraphEdge] = {}
        self.attack_paths: list[AttackPath] = []
        self.metadata: dict = {}

        # Indexes for fast lookups
        self._nodes_by_type: dict[NodeType, set[str]] = {t: set() for t in NodeType}
        self._edges_by_source: dict[str, set[str]] = {}
        self._edges_by_target: dict[str, set[str]] = {}
        self._edges_by_type: dict[EdgeType, set[str]] = {t: set() for t in EdgeType}

        # Callbacks for live updates
        self.on_node_added: Callable[[GraphNode], None] | None = None
        self.on_edge_added: Callable[[GraphEdge], None] | None = None
        self.on_node_updated: Callable[[GraphNode], None] | None = None
        self.on_path_found: Callable[[AttackPath], None] | None = None

        # Track changes for undo/redo
        self._history: list[dict] = []
        self._history_index: int = -1

    def _generate_node_id(self, node_type: NodeType, identifier: str) -> str:
        """Generate a unique node ID."""
        digest = hashlib.md5(identifier.encode(), usedforsecurity=False).hexdigest()[:12]
        return f"{node_type.value}:{digest}"

    def _generate_edge_id(self, source_id: str, target_id: str, edge_type: EdgeType) -> str:
        """Generate a unique edge ID."""
        combined = f"{source_id}-{edge_type.value}-{target_id}"
        digest = hashlib.md5(combined.encode(), usedforsecurity=False).hexdigest()[:12]
        return f"edge:{digest}"

    def add_node(
        self,
        node_type: NodeType,
        label: str,
        identifier: str | None = None,
        status: NodeStatus = NodeStatus.DISCOVERED,
        properties: dict | None = None,
        metadata: dict | None = None,
    ) -> GraphNode:
        """
        Add a node to the graph.

        Args:
            node_type: Type of node (HOST, SERVICE, etc.)
            label: Display label for the node
            identifier: Unique identifier (defaults to label)
            status: Node status
            properties: Additional properties
            metadata: Metadata about discovery

        Returns:
            The created or existing node
        """
        identifier = identifier or label
        node_id = self._generate_node_id(node_type, identifier)

        if node_id in self.nodes:
            # Update existing node if needed
            existing = self.nodes[node_id]
            if properties:
                _merge_properties(existing.properties, properties)
            if metadata:
                _merge_properties(existing.metadata, metadata)
            if STATUS_ORDER[status] > STATUS_ORDER[existing.status]:
                existing.status = status
            if self.on_node_updated:
                self.on_node_updated(existing)
            return existing

        node = GraphNode(
            id=node_id,
            node_type=node_type,
            label=label,
            status=status,
            properties=properties or {},
            metadata=metadata or {},
        )

        self.nodes[node_id] = node
        self._nodes_by_type[node_type].add(node_id)

        if self.on_node_added:
            self.on_node_added(node)

        return node

    def add_edge(
        self,
        source_id: str,
        target_id: str,
        edge_type: EdgeType,
        label: str = "",
        weight: float = 1.0,
        properties: dict | None = None,
    ) -> GraphEdge | None:
        """
        Add an edge between nodes.

        Args:
            source_id: Source node ID
            target_id: Target node ID
            edge_type: Type of relationship
            label: Display label
            weight: Edge weight (for path calculations)
            properties: Additional properties

        Returns:
            The created edge, or None if nodes don't exist
        """
        if source_id not in self.nodes or target_id not in self.nodes:
            return None

        edge_id = self._generate_edge_id(source_id, target_id, edge_type)

        if edge_id in self.edges:
            existing = self.edges[edge_id]
            _merge_properties(existing.properties, properties or {})
            return existing

        edge = GraphEdge(
            id=edge_id,
            source_id=source_id,
            target_id=target_id,
            edge_type=edge_type,
            label=label,
            weight=weight,
            properties=properties or {},
        )

        self.edges[edge_id] = edge

        # Update indexes
        if source_id not in self._edges_by_source:
            self._edges_by_source[source_id] = set()
        self._edges_by_source[source_id].add(edge_id)

        if target_id not in self._edges_by_target:
            self._edges_by_target[target_id] = set()
        self._edges_by_target[target_id].add(edge_id)

        self._edges_by_type[edge_type].add(edge_id)

        if self.on_edge_added:
            self.on_edge_added(edge)

        return edge

    def ingest_observation(self, observation: Any) -> GraphNode | None:
        """Merge a typed Observation or its dictionary into the graph.

        Supported kinds are host, computer, domain, user, group, service,
        share, session, credential, identity, role, policy, resource and
        tenant. Unsupported kinds return None.
        ``attributes`` may contain ``identifier``, ``name``, ``host``/``ip``,
        ``domain``, ``groups`` (principal memberships), ``members`` (group
        members), ``user``/``username`` (session/credential identity), and
        ``authenticated``/``admin`` (explicit credential access evidence).
        Relationship endpoints can be strings or {identifier, name, kind} maps.
        Node provenance lives in metadata; edge provenance lives in properties.
        """
        from purplesploit.core.execution import Observation

        data = observation.to_dict() if hasattr(observation, "to_dict") else dict(observation)
        types = {kind.value: kind for kind in NodeType}
        types["finding"] = NodeType.VULNERABILITY
        supported = {"host", "computer", "domain", "user", "group", "service",
                     "share", "session", "credential", "identity", "role",
                     "policy", "resource", "tenant", "finding"}
        kind = data.get("kind")
        if kind not in supported:
            return None
        if not data.get("observation_id"):
            fields = Observation.__dataclass_fields__
            data = Observation(**{key: value for key, value in data.items() if key in fields}).to_dict()
        attrs = dict(data.get("attributes") or {})
        target = str(data.get("target") or "")
        provenance = {"source_observation_ids": [data["observation_id"]]}
        if data.get("source_execution_id"):
            provenance["source_execution_ids"] = [data["source_execution_id"]]
        try:
            status = NodeStatus(attrs.get("status", "discovered"))
        except (TypeError, ValueError):
            status = NodeStatus.DISCOVERED

        def node(node_kind, identifier, properties=None, label=None):
            return self.add_node(types[node_kind], label or str(identifier), str(identifier),
                                 status=status if node_kind == kind else NodeStatus.DISCOVERED,
                                 properties=properties, metadata=provenance.copy())

        def edge(source, destination, relationship):
            return self.add_edge(source.id, destination.id, relationship, properties=provenance.copy())

        def principal(value, default_kind="user"):
            if isinstance(value, dict):
                value_kind = str(value.get("kind") or value.get("type") or default_kind).lower()
                value_id = value.get("identifier") or value.get("id") or value.get("name")
                if value_kind not in supported or not value_id:
                    return None
                return node(value_kind, value_id, value)
            if value and domain_name and default_kind in {"user", "group"} and not any(
                token in str(value) for token in ("\\", "@")
            ):
                value = f"{domain_name}\\{value}"
            return node(default_kind, value) if value else None

        domain_name = attrs.get("domain")
        name = (attrs.get("name") or attrs.get("title") or attrs.get("username") or attrs.get("user")
                or attrs.get("share") or attrs.get("group") or attrs.get("hostname")
                or (domain_name if kind == "domain" else None) or target)
        host_name = attrs.get("host") or attrs.get("ip")
        if kind in {"service", "share", "session"}:
            host_name = host_name or target
        if kind == "service" and attrs.get("resource_owner"):
            # Logical platform services (for example Kubernetes Services) are
            # owned by resources, not synthetic host nodes named after a UID.
            # Their explicit HAS_SERVICE relationship is projected below.
            host_name = None
        host = node("host", host_name, {"ip": host_name}) if host_name else None
        properties = dict(attrs)
        for key in ("port", "protocol", "service", "version"):
            if data.get(key) is not None:
                properties[key] = data[key]
        identifier = attrs.get("identifier")
        if not identifier:
            if kind in {"host", "computer"}:
                identifier = host_name or target
            elif kind == "service":
                port = properties.get("port")
                if port is None or host is None:
                    return None
                # Keep existing TCP add_service IDs; distinguish other transports.
                protocol = properties.get("protocol", "tcp")
                identifier = f"{host_name}:{port}" + (f"/{protocol}" if protocol != "tcp" else "")
                name = f"{properties.get('service', 'unknown')}:{port}"
            elif kind == "share":
                identifier = f"{host_name}:{name}"
            elif kind == "session":
                identifier = f"{host_name}:{name}:{attrs.get('session_id', '')}"
            else:
                identifier = f"{domain_name}\\{name}" if domain_name and kind != "domain" else name
        if not identifier:
            return None
        result = node(kind, identifier, properties, str(name))
        if host and kind == "computer":
            edge(result, host, EdgeType.IDENTIFIES)
        if host and kind in {"service", "share"}:
            edge(host, result, EdgeType.HAS_SERVICE if kind == "service" else EdgeType.CONTAINS)
        if domain_name and kind != "domain":
            edge(node("domain", domain_name), result, EdgeType.CONTAINS)
        groups = attrs.get("groups", [])
        for value in groups if isinstance(groups, list) else [groups]:
            group = principal(value, "group")
            if group:
                edge(result, group, EdgeType.MEMBER_OF)
        if kind == "group":
            for value in attrs.get("members", []):
                member = principal(value)
                if member:
                    edge(member, result, EdgeType.MEMBER_OF)
        if kind in {"session", "credential", "identity"}:
            user_name = attrs.get("username") or attrs.get("user")
            user = principal(user_name) if user_name else None
            if user and kind == "session":
                edge(result, user, EdgeType.SESSION_USER)
                if host:
                    edge(host, user, EdgeType.HAS_SESSION)
            elif user:
                edge(result, user, EdgeType.IDENTIFIES)
            if host and kind == "session":
                edge(result, host, EdgeType.SESSION_ON)
            if host and kind == "credential" and attrs.get("authenticated") is True:
                edge(result, host, EdgeType.AUTHENTICATES_TO)
            if host and attrs.get("admin") is True:
                edge(user or result, host, EdgeType.ADMIN_TO)
        relationship_types = {
            relationship.value: relationship for relationship in EdgeType
        }
        relationships = attrs.get("relationships", [])
        if isinstance(relationships, dict):
            relationships = [relationships]
        for relationship in relationships:
            if not isinstance(relationship, dict):
                continue
            relationship_type = relationship_types.get(
                str(relationship.get("type", "")).lower()
            )
            target_kind = str(
                relationship.get("target_kind")
                or relationship.get("kind")
                or "resource"
            ).lower()
            target_identifier = (
                relationship.get("target")
                or relationship.get("target_id")
                or relationship.get("identifier")
            )
            if (
                relationship_type is None
                or target_kind not in supported
                or not target_identifier
            ):
                continue
            destination = node(
                target_kind,
                target_identifier,
                relationship.get("properties"),
                relationship.get("label"),
            )
            source, target_node = result, destination
            if relationship.get("direction") == "in":
                source, target_node = destination, result
            relationship_edge = edge(source, target_node, relationship_type)
            if relationship_edge is not None:
                _merge_properties(
                    relationship_edge.properties,
                    {
                        key: value
                        for key, value in relationship.items()
                        if key
                        not in {
                            "type",
                            "target",
                            "target_id",
                            "identifier",
                            "target_kind",
                            "kind",
                            "direction",
                        }
                    },
                )
        return result

    def ingest_observations(self, observations) -> list[GraphNode]:
        """Ingest supported observations, returning one node per supported item."""
        return [node for item in observations if (node := self.ingest_observation(item)) is not None]

    def add_host(
        self,
        ip: str,
        hostname: str | None = None,
        os: str | None = None,
        status: NodeStatus = NodeStatus.DISCOVERED,
    ) -> GraphNode:
        """Convenience method to add a host node."""
        label = hostname or ip
        props = {"ip": ip}
        if hostname:
            props["hostname"] = hostname
        if os:
            props["os"] = os

        return self.add_node(
            node_type=NodeType.HOST,
            label=label,
            identifier=ip,
            status=status,
            properties=props,
        )

    def add_service(
        self,
        host_ip: str,
        port: int,
        service: str,
        version: str | None = None,
    ) -> GraphNode:
        """Convenience method to add a service and link to host."""
        host = self.get_node_by_identifier(NodeType.HOST, host_ip)
        if not host:
            host = self.add_host(host_ip)

        identifier = f"{host_ip}:{port}"
        label = f"{service}:{port}"

        props = {"port": port, "service": service}
        if version:
            props["version"] = version

        service_node = self.add_node(
            node_type=NodeType.SERVICE,
            label=label,
            identifier=identifier,
            properties=props,
        )

        self.add_edge(host.id, service_node.id, EdgeType.HAS_SERVICE)

        return service_node

    def add_credential(
        self,
        username: str,
        password: str | None = None,
        hash_value: str | None = None,
        domain: str | None = None,
        cred_type: str = "password",
    ) -> GraphNode:
        """Convenience method to add a credential node."""
        identifier = f"{domain}\\{username}" if domain else username
        label = identifier

        props = {
            "username": username,
            "type": cred_type,
        }
        if password:
            props["has_password"] = True
        if hash_value:
            props["has_hash"] = True
        if domain:
            props["domain"] = domain

        return self.add_node(
            node_type=NodeType.CREDENTIAL,
            label=label,
            identifier=identifier,
            properties=props,
        )

    def add_vulnerability(
        self,
        service_id: str,
        name: str,
        severity: str = "medium",
        cve: str | None = None,
        description: str | None = None,
    ) -> GraphNode:
        """Convenience method to add a vulnerability linked to a service."""
        identifier = f"{service_id}:{name}"

        props = {
            "name": name,
            "severity": severity,
        }
        if cve:
            props["cve"] = cve
        if description:
            props["description"] = description

        vuln = self.add_node(
            node_type=NodeType.VULNERABILITY,
            label=name,
            identifier=identifier,
            properties=props,
        )

        self.add_edge(service_id, vuln.id, EdgeType.HAS_VULNERABILITY)

        return vuln

    def link_credential_to_host(
        self,
        credential_id: str,
        host_id: str,
        service: str | None = None,
    ) -> GraphEdge | None:
        """Link a credential to a host it can authenticate to."""
        props = {}
        if service:
            props["service"] = service

        return self.add_edge(
            credential_id,
            host_id,
            EdgeType.AUTHENTICATES_TO,
            properties=props,
        )

    def mark_compromised(self, node_id: str) -> bool:
        """Mark a node as compromised."""
        if node_id in self.nodes:
            node = self.nodes[node_id]
            if STATUS_ORDER[node.status] < STATUS_ORDER[NodeStatus.COMPROMISED]:
                node.status = NodeStatus.COMPROMISED
            if self.on_node_updated:
                self.on_node_updated(self.nodes[node_id])
            return True
        return False

    def get_node_by_identifier(self, node_type: NodeType, identifier: str) -> GraphNode | None:
        """Get a node by its type and identifier."""
        node_id = self._generate_node_id(node_type, identifier)
        return self.nodes.get(node_id)

    def get_nodes_by_type(self, node_type: NodeType) -> list[GraphNode]:
        """Get all nodes of a specific type."""
        return [self.nodes[nid] for nid in self._nodes_by_type[node_type]]

    def get_edges_from(self, node_id: str) -> list[GraphEdge]:
        """Get all edges originating from a node."""
        edge_ids = self._edges_by_source.get(node_id, set())
        return [self.edges[eid] for eid in edge_ids]

    def get_edges_to(self, node_id: str) -> list[GraphEdge]:
        """Get all edges pointing to a node."""
        edge_ids = self._edges_by_target.get(node_id, set())
        return [self.edges[eid] for eid in edge_ids]

    def get_edges_by_type(self, edge_type: EdgeType) -> list[GraphEdge]:
        """Get all edges with a specific relationship type."""
        return [self.edges[eid] for eid in self._edges_by_type.get(edge_type, set())]

    def get_neighbors(self, node_id: str) -> list[GraphNode]:
        """Get all nodes connected to a given node."""
        neighbors = set()

        for edge in self.get_edges_from(node_id):
            neighbors.add(edge.target_id)
        for edge in self.get_edges_to(node_id):
            neighbors.add(edge.source_id)

        return [self.nodes[nid] for nid in neighbors if nid in self.nodes]

    def find_attack_paths(
        self,
        start_node_id: str,
        target_node_id: str,
        max_depth: int = 10,
    ) -> list[AttackPath]:
        """
        Find all attack paths between two nodes.

        Uses DFS to find all paths, tracking edges used.
        """
        if start_node_id not in self.nodes or target_node_id not in self.nodes:
            return []
        paths = []

        def dfs(current: str, target: str, visited: set, path_nodes: list, path_edges: list, depth: int):
            if depth > max_depth:
                return

            if current == target:
                digest = hashlib.md5(
                    ':'.join(path_nodes + path_edges).encode(), usedforsecurity=False,
                ).hexdigest()[:12]
                path_id = f"path:{digest}"
                paths.append(AttackPath(
                    id=path_id,
                    nodes=path_nodes.copy(),
                    edges=path_edges.copy(),
                    risk_score=self._calculate_path_risk(path_nodes),
                    description="Directed relationship path; traversability is not proof of exploitation",
                ))
                return

            for edge in sorted(self.get_edges_from(current), key=lambda item: item.id):
                if edge.target_id not in visited:
                    visited.add(edge.target_id)
                    path_nodes.append(edge.target_id)
                    path_edges.append(edge.id)

                    dfs(edge.target_id, target, visited, path_nodes, path_edges, depth + 1)

                    path_nodes.pop()
                    path_edges.pop()
                    visited.remove(edge.target_id)

        visited = {start_node_id}
        dfs(start_node_id, target_node_id, visited, [start_node_id], [], 0)

        # Sort by risk score (highest first)
        paths.sort(key=lambda p: p.risk_score, reverse=True)
        self._store_paths(paths)
        return paths

    def _store_paths(self, paths: list[AttackPath]) -> None:
        """Retain derived paths for statistics, callbacks and serialization."""
        existing = {path.id: path for path in self.attack_paths}
        for path in paths:
            is_new = path.id not in existing
            existing[path.id] = path
            if is_new and self.on_path_found:
                self.on_path_found(path)
        self.attack_paths = sorted(existing.values(), key=lambda path: (-path.risk_score, path.id))

    def derive_attack_paths(self, max_depth: int = 10) -> list[AttackPath]:
        """Refresh directed routes from compromised principals to marked targets.

        Routes describe graph connectivity, not a claim that each relationship is
        exploitable. Explicit find_attack_paths calls can use any endpoint pair.
        """
        self.attack_paths = []
        starts = [node.id for node in self.nodes.values()
                  if node.status in {NodeStatus.COMPROMISED, NodeStatus.PIVOT, NodeStatus.DOMAIN_ADMIN}]
        targets = [node.id for node in self.nodes.values()
                   if node.status in {NodeStatus.TARGET, NodeStatus.DOMAIN_ADMIN}]
        for start in sorted(starts):
            for target in sorted(targets):
                if start != target:
                    self.find_attack_paths(start, target, max_depth)
        return self.attack_paths

    def _calculate_path_risk(self, node_ids: list[str]) -> float:
        """Calculate risk score for a path."""
        score = 0.0

        for node_id in node_ids:
            node = self.nodes.get(node_id)
            if not node:
                continue

            # Higher score for certain node types
            if node.node_type == NodeType.VULNERABILITY:
                severity = node.properties.get("severity", "medium").lower()
                severity_scores = {"critical": 10, "high": 7, "medium": 4, "low": 1}
                score += severity_scores.get(severity, 4)
            elif node.node_type == NodeType.CREDENTIAL:
                score += 5
            elif node.node_type == NodeType.HOST:
                if node.status == NodeStatus.COMPROMISED:
                    score += 3

        return score

    def find_lateral_paths(self, start_host_id: str) -> list[AttackPath]:
        """Find all possible lateral movement paths from a compromised host."""
        paths = []

        # Get credentials that can authenticate from this host
        for edge in self.get_edges_to(start_host_id):
            if edge.edge_type == EdgeType.AUTHENTICATES_TO:
                cred_node = self.nodes.get(edge.source_id)
                if not cred_node:
                    continue

                # Find other hosts this credential can access
                for cred_edge in self.get_edges_from(cred_node.id):
                    if cred_edge.edge_type == EdgeType.AUTHENTICATES_TO:
                        target_host = cred_edge.target_id
                        if target_host != start_host_id:
                            path_id = f"lateral:{start_host_id}-{target_host}"
                            paths.append(AttackPath(
                                id=f"{path_id}-{cred_node.id}",
                                nodes=[start_host_id, cred_node.id, target_host],
                                edges=[edge.id, cred_edge.id],
                                risk_score=5.0,
                                description=f"Candidate credential reuse via {cred_node.label}; possession on source host is unproven",
                            ))

        self._store_paths(paths)
        return paths

    def get_statistics(self) -> dict:
        """Get graph statistics."""
        compromised_hosts = sum(
            1 for nid in self._nodes_by_type[NodeType.HOST]
            if self.nodes[nid].status == NodeStatus.COMPROMISED
        )

        return {
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "hosts": len(self._nodes_by_type[NodeType.HOST]),
            "services": len(self._nodes_by_type[NodeType.SERVICE]),
            "credentials": len(self._nodes_by_type[NodeType.CREDENTIAL]),
            "vulnerabilities": len(self._nodes_by_type[NodeType.VULNERABILITY]),
            "compromised_hosts": compromised_hosts,
            "attack_paths": len(self.attack_paths),
        }

    def to_dict(self) -> dict:
        """Export graph to dictionary."""
        return {
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges.values()],
            "attack_paths": [p.to_dict() for p in self.attack_paths],
            "statistics": self.get_statistics(),
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "AttackGraph":
        """Import graph from dictionary."""
        graph = cls()
        graph.metadata = data.get("metadata", {})

        for node_data in data.get("nodes", []):
            node = GraphNode.from_dict(node_data)
            graph.nodes[node.id] = node
            graph._nodes_by_type[node.node_type].add(node.id)

        for edge_data in data.get("edges", []):
            edge = GraphEdge.from_dict(edge_data)
            graph.edges[edge.id] = edge

            if edge.source_id not in graph._edges_by_source:
                graph._edges_by_source[edge.source_id] = set()
            graph._edges_by_source[edge.source_id].add(edge.id)

            if edge.target_id not in graph._edges_by_target:
                graph._edges_by_target[edge.target_id] = set()
            graph._edges_by_target[edge.target_id].add(edge.id)

            graph._edges_by_type[edge.edge_type].add(edge.id)

        graph.attack_paths = [AttackPath(**path) for path in data.get("attack_paths", [])
                              if all(node in graph.nodes for node in path.get("nodes", []))
                              and all(edge in graph.edges for edge in path.get("edges", []))]
        return graph

    def to_json(self, indent: int | None = 2) -> str:
        """Export graph to JSON string."""
        return json.dumps(self.to_dict(), indent=indent, default=str)

    @classmethod
    def from_json(cls, json_str: str) -> "AttackGraph":
        """Import graph from JSON string."""
        return cls.from_dict(json.loads(json_str))

    def to_csv(self) -> dict[str, str]:
        """Return generic ``nodes`` and ``edges`` CSV texts.

        Nested properties/metadata are JSON cells, retaining evidence references.
        This is a generic interchange export, not a BloodHound upload format.
        """
        result = {}
        for name, fields, records in (
            ("nodes", ["id", "type", "label", "status", "properties", "metadata", "discovered_at"],
             [node.to_dict() for node in sorted(self.nodes.values(), key=lambda node: node.id)]),
            ("edges", ["id", "source", "target", "type", "label", "weight", "properties", "created_at"],
             [edge.to_dict() for edge in sorted(self.edges.values(), key=lambda edge: edge.id)]),
        ):
            output = io.StringIO(newline="")
            writer = csv.DictWriter(output, fieldnames=fields)
            writer.writeheader()
            for record in records:
                writer.writerow({key: json.dumps(value, sort_keys=True) if isinstance(value, (dict, list)) else value
                                 for key, value in record.items()})
            result[name] = output.getvalue()
        return result

    def to_bloodhound(self, version: int = 5) -> dict[str, dict]:
        """Export the supported AD collector subset (see interop.bloodhound)."""
        from purplesploit.interop.bloodhound import export_bloodhound

        return export_bloodhound(self, version=version)

    def to_cytoscape(self) -> dict:
        """
        Export graph in Cytoscape.js format for web visualization.

        Returns a dict with 'nodes' and 'edges' arrays in Cytoscape format.
        """
        cyto_nodes = []
        cyto_edges = []

        # Color mapping for node types
        type_colors = {
            NodeType.HOST: "#4A90D9",
            NodeType.SERVICE: "#50C878",
            NodeType.CREDENTIAL: "#FFD700",
            NodeType.VULNERABILITY: "#FF6B6B",
            NodeType.SHARE: "#9B59B6",
            NodeType.USER: "#3498DB",
            NodeType.GROUP: "#1ABC9C",
            NodeType.DOMAIN: "#E74C3C",
            NodeType.SESSION: "#F39C12",
        }

        status_shapes = {
            NodeStatus.DISCOVERED: "ellipse",
            NodeStatus.SCANNED: "ellipse",
            NodeStatus.COMPROMISED: "star",
            NodeStatus.PIVOT: "diamond",
            NodeStatus.TARGET: "triangle",
            NodeStatus.DOMAIN_ADMIN: "hexagon",
        }

        for node in self.nodes.values():
            cyto_nodes.append({
                "data": {
                    "id": node.id,
                    "label": node.label,
                    "type": node.node_type.value,
                    "status": node.status.value,
                    "color": type_colors.get(node.node_type, "#888888"),
                    "shape": status_shapes.get(node.status, "ellipse"),
                    **node.properties,
                },
            })

        for edge in self.edges.values():
            cyto_edges.append({
                "data": {
                    "id": edge.id,
                    "source": edge.source_id,
                    "target": edge.target_id,
                    "label": edge.label or edge.edge_type.value,
                    "type": edge.edge_type.value,
                    "weight": edge.weight,
                },
            })

        return {
            "nodes": cyto_nodes,
            "edges": cyto_edges,
        }

    def to_graphviz(self) -> str:
        """
        Export graph in GraphViz DOT format.

        Returns a DOT string for rendering with graphviz.
        """
        lines = ["digraph AttackGraph {"]
        lines.append("  rankdir=LR;")
        lines.append("  node [fontname=\"Arial\"];")
        lines.append("  edge [fontname=\"Arial\", fontsize=10];")
        lines.append("")

        # Node styles by type
        type_styles = {
            NodeType.HOST: 'shape=box, style=filled, fillcolor="#4A90D9"',
            NodeType.SERVICE: 'shape=ellipse, style=filled, fillcolor="#50C878"',
            NodeType.CREDENTIAL: 'shape=diamond, style=filled, fillcolor="#FFD700"',
            NodeType.VULNERABILITY: 'shape=octagon, style=filled, fillcolor="#FF6B6B"',
            NodeType.SHARE: 'shape=folder, style=filled, fillcolor="#9B59B6"',
            NodeType.USER: 'shape=ellipse, style=filled, fillcolor="#3498DB"',
            NodeType.GROUP: 'shape=ellipse, style=filled, fillcolor="#1ABC9C"',
            NodeType.DOMAIN: 'shape=house, style=filled, fillcolor="#E74C3C"',
            NodeType.SESSION: 'shape=parallelogram, style=filled, fillcolor="#F39C12"',
        }

        # Add nodes
        for node in self.nodes.values():
            style = type_styles.get(node.node_type, "")
            label = node.label.replace('"', '\\"')
            compromised = ', penwidth=3, color=red' if node.status == NodeStatus.COMPROMISED else ''
            lines.append(f'  "{node.id}" [label="{label}", {style}{compromised}];')

        lines.append("")

        # Add edges
        for edge in self.edges.values():
            label = edge.label or edge.edge_type.value.replace("_", " ")
            lines.append(f'  "{edge.source_id}" -> "{edge.target_id}" [label="{label}"];')

        lines.append("}")

        return "\n".join(lines)

    def clear(self):
        """Clear the graph."""
        self.nodes.clear()
        self.edges.clear()
        self.attack_paths.clear()
        self.metadata.clear()

        for type_set in self._nodes_by_type.values():
            type_set.clear()
        self._edges_by_source.clear()
        self._edges_by_target.clear()
        for type_set in self._edges_by_type.values():
            type_set.clear()


def create_attack_graph() -> AttackGraph:
    """Factory function to create a new attack graph."""
    return AttackGraph()
