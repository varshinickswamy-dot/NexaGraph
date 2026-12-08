from backend.network_routes import router as network_router
from contextlib import asynccontextmanager
import csv
import json
import logging
import os
import re
from uuid import uuid4
from pathlib import Path
from backend.vulnerability_routes import router as vulnerability_router
from backend.auth_routes import router as auth_router, get_current_user, require_roles
from backend.incident_routes import router as incident_router
from backend.ml.api import router as ml_router

from backend.intelligence_routes import router as intelligence_router
from backend.security_event_routes import router as security_event_router
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy import text
from fastapi.middleware.cors import CORSMiddleware
from neo4j import GraphDatabase
from pydantic import BaseModel, Field
from backend.database import check_database_connection, engine
from backend.organization_provisioning import provision_organization_demo_data

load_dotenv()

NEO4J_URI = os.getenv("NEO4J_URI")
NEO4J_USER = os.getenv("NEO4J_USER")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")

logger = logging.getLogger(__name__)
driver = None
GRAPH_STATE = {"nodes": [], "edges": []}
ROOT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT_DIR / "data"


def record_audit_event(current_user: dict, action: str, entity_type: str, entity_id: str, details: dict | None = None):
    """Best-effort audit trail for graph mutations; never expose audit failures to clients."""
    organization_id = current_user.get("organization_id")
    user_id = current_user.get("id")
    if not organization_id or not user_id:
        return
    try:
        with engine.begin() as connection:
            connection.execute(
                text("""
                    INSERT INTO audit_logs (
                        organization_id, user_id, action,
                        entity_type, entity_id, details
                    )
                    VALUES (
                        :organization_id, :user_id, :action,
                        :entity_type, :entity_id, CAST(:details AS JSONB)
                    )
                """),
                {
                    "organization_id": organization_id,
                    "user_id": user_id,
                    "action": action,
                    "entity_type": entity_type,
                    "entity_id": str(entity_id),
                    "details": json.dumps(details or {}),
                },
            )
    except Exception:
        logger.exception("Audit event could not be persisted: %s", action)


def load_fallback_graph():
    assets_path = DATA_DIR / "assets.csv"
    connections_path = DATA_DIR / "connections.csv"

    nodes_by_id = {}
    if assets_path.exists():
        with assets_path.open("r", newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                cleaned = {key: (value.strip() if isinstance(value, str) else value) for key, value in row.items()}
                asset_id = cleaned.get("id")
                if not asset_id:
                    continue
                nodes_by_id[asset_id] = {
                    "id": asset_id,
                    "name": cleaned.get("name", ""),
                    "type": cleaned.get("type", ""),
                    "ip": cleaned.get("ip", ""),
                    "criticality": cleaned.get("criticality", "Medium"),
                    "exposed": cleaned.get("exposed", "No"),
                    "compromised": cleaned.get("compromised", "No"),
                }

    nodes = list(nodes_by_id.values())

    edges = []
    if connections_path.exists():
        with connections_path.open("r", newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                source = (row.get("source") or "").strip()
                target = (row.get("target") or "").strip()
                if not source or not target:
                    continue
                relationship = (row.get("relationship") or "CONNECTS").strip().upper()
                protocol = (row.get("protocol") or "TCP").strip()
                edges.append({
                    "source": source,
                    "target": target,
                    "relationship": relationship,
                    "protocol": protocol,
                })

    return {"nodes": nodes, "edges": edges}


def ensure_fallback_graph():
    if not GRAPH_STATE["nodes"] and not GRAPH_STATE["edges"]:
        GRAPH_STATE.update(load_fallback_graph())


def ensure_attack_graph_schema():
    """Apply the small additive schema change required by persistent graph state."""
    with engine.begin() as connection:
        connection.execute(text("""
            ALTER TABLE assets_metadata
            ADD COLUMN IF NOT EXISTS exposed VARCHAR(3) NOT NULL DEFAULT 'No'
        """))
        connection.execute(text("""
            ALTER TABLE assets_metadata
            ADD COLUMN IF NOT EXISTS compromised VARCHAR(3) NOT NULL DEFAULT 'No'
        """))
        # Restore the intentional attack-surface state for existing seeded
        # demo assets only. User-created assets have unrelated IDs and remain
        # untouched.
        connection.execute(text("""
            UPDATE assets_metadata
            SET exposed = 'Yes'
            WHERE graph_asset_id LIKE '%-web-server-01'
               OR graph_asset_id LIKE '%-firewall-01'
        """))
        connection.execute(text("""
            UPDATE assets_metadata
            SET compromised = 'Yes'
            WHERE graph_asset_id LIKE '%-employee-laptop-01'
        """))



@asynccontextmanager
async def lifespan(app: FastAPI):
    global driver

    # Keep the deployed database compatible with the graph API without
    # requiring a manual Render shell command after deployment.
    ensure_attack_graph_schema()
    driver = None
    if all([NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD]):
        candidate_driver = None
        try:
            candidate_driver = GraphDatabase.driver(
                NEO4J_URI,
                auth=(NEO4J_USER, NEO4J_PASSWORD),
            )
            # Do not let a temporary Aura pause, DNS issue, or network timeout
            # prevent FastAPI from binding the Render web-service port.
            candidate_driver.verify_connectivity()
            driver = candidate_driver
            logger.info("Neo4j connectivity verified.")
        except Exception:
            logger.exception(
                "Neo4j is unavailable during startup; starting API in fallback mode."
            )
            if candidate_driver is not None:
                try:
                    candidate_driver.close()
                except Exception:
                    logger.exception("Could not close failed Neo4j driver.")
            ensure_fallback_graph()
    else:
        logger.warning(
            "Neo4j environment is incomplete; starting API with fallback graph data."
        )
        ensure_fallback_graph()

    try:
        yield
    finally:
        if driver is not None:
            driver.close()
            driver = None


app = FastAPI(title="NexaGraph AI", lifespan=lifespan)

app.include_router(network_router)
app.include_router(vulnerability_router)
app.include_router(incident_router)
app.include_router(security_event_router)
app.include_router(intelligence_router)
app.include_router(auth_router)
app.include_router(ml_router)

# CORS configuration:
# Keep local development origins and add deployed frontend origin(s)
# through the FRONTEND_ORIGINS environment variable on Render.
# Separate multiple frontend domains with commas.
configured_frontend_origins = os.getenv("FRONTEND_ORIGINS", "")

frontend_origins = [
    origin.strip().rstrip("/")
    for origin in configured_frontend_origins.split(",")
    if origin.strip()
]

allowed_origins = [
    "http://127.0.0.1:5173",
    "http://localhost:5173",
]

for origin in frontend_origins:
    if origin not in allowed_origins:
        allowed_origins.append(origin)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


class AssetInput(BaseModel):
    id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=100)
    type: str = Field(min_length=1, max_length=50)
    ip: str = Field(min_length=1, max_length=100)
    criticality: str = Field(min_length=1, max_length=20)
    exposed: str = Field(min_length=1, max_length=3)
    compromised: str = Field(min_length=1, max_length=3)


class ConnectionInput(BaseModel):
    source: str = Field(min_length=1, max_length=50)
    target: str = Field(min_length=1, max_length=50)
    relationship: str = Field(min_length=1, max_length=40)
    protocol: str = Field(default="TCP", min_length=1, max_length=30)


def graph_data(organization_id: str | None = None):
    """
    Return the tenant-scoped enterprise graph directly from PostgreSQL.

    PostgreSQL is the source of truth. Neo4j remains an optional projection,
    never a dependency for dashboard rendering or attack-path analysis.
    """
    with engine.connect() as connection:
        assets = connection.execute(
            text("""
                SELECT
                    id,
                    organization_id,
                    graph_asset_id,
                    asset_name,
                    asset_type,
                    ip_address::text AS ip,
                    criticality,
                    environment,
                    exposed,
                    compromised
                FROM assets_metadata
                WHERE (
                    CAST(:organization_id AS UUID) IS NULL
                    OR organization_id = CAST(:organization_id AS UUID)
                )
                ORDER BY organization_id, asset_name, id
            """),
            {"organization_id": organization_id},
        ).mappings().all()

        relationships = connection.execute(
            text("""
                SELECT
                    nr.id,
                    nr.organization_id,
                    nr.source_asset_id,
                    nr.target_asset_id,
                    nr.relationship_type,
                    nr.protocol,
                    nr.port,
                    nr.direction,
                    nr.status,
                    source.graph_asset_id AS source_graph_id,
                    target.graph_asset_id AS target_graph_id
                FROM asset_network_relationships nr
                JOIN assets_metadata source
                  ON source.id = nr.source_asset_id
                 AND source.organization_id = nr.organization_id
                JOIN assets_metadata target
                  ON target.id = nr.target_asset_id
                 AND target.organization_id = nr.organization_id
                WHERE (
                    CAST(:organization_id AS UUID) IS NULL
                    OR nr.organization_id = CAST(:organization_id AS UUID)
                )
                  AND nr.status = 'ACTIVE'
                ORDER BY nr.created_at, nr.id
            """),
            {"organization_id": organization_id},
        ).mappings().all()

    node_id_by_database_id = {}
    nodes = []
    for asset in assets:
        org_id = str(asset["organization_id"])
        graph_asset_id = str(asset["graph_asset_id"])
        # Keep IDs compact inside a tenant; disambiguate only platform-wide views.
        node_id = graph_asset_id if organization_id else f"{org_id}:{graph_asset_id}"
        node_id_by_database_id[str(asset["id"])] = node_id
        nodes.append({
            "id": node_id,
            "name": asset["asset_name"] or graph_asset_id,
            "type": asset["asset_type"] or "Asset",
            "ip": asset["ip"] or "",
            "criticality": str(asset["criticality"] or "Medium").title(),
            "exposed": asset["exposed"] or "No",
            "compromised": asset["compromised"] or "No",
            "environment": asset["environment"] or "Unknown",
            "organization_id": org_id,
            "is_demo": graph_asset_id.startswith(f"NG-{org_id.replace('-', '')[:8]}-"),
        })

    edges = []
    for relationship in relationships:
        source = node_id_by_database_id.get(str(relationship["source_asset_id"]))
        target = node_id_by_database_id.get(str(relationship["target_asset_id"]))
        if not source or not target:
            continue
        relationship_type = str(relationship["relationship_type"] or "CONNECTS_TO").upper()
        edges.append({
            "id": str(relationship["id"]),
            "source": source,
            "target": target,
            "relationship": relationship_type,
            "protocol": relationship["protocol"] or "TCP",
            "port": relationship["port"],
            "direction": relationship["direction"] or "OUTBOUND",
            "organization_id": str(relationship["organization_id"]),
        })

    return {"nodes": nodes, "edges": edges}


@app.get("/")
def home():
    return {"message": "NexaGraph AI Backend Running"}

@app.get("/health")
@app.get("/api/health")
def health():
    if driver is None:
        ensure_fallback_graph()
        return {"status": "healthy", "neo4j": "optional-unavailable", "graph_source": "postgresql"}

    try:
        driver.verify_connectivity()
        return {"status": "healthy", "neo4j": "connected", "graph_source": "postgresql"}
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Neo4j is unavailable.",
        ) from exc


@app.get("/health/database")
def database_health(current_user: dict = Depends(get_current_user)):
    return check_database_connection()


@app.get("/graph")
def get_graph(current_user: dict = Depends(get_current_user)):
    try:
        organization_id = None if current_user.get("role") == "SUPER_ADMIN" else current_user.get("organization_id")
        if not organization_id and current_user.get("role") != "SUPER_ADMIN":
            raise HTTPException(status_code=403, detail="Your account is not assigned to an organization.")

        # Older tenants created before organization demo provisioning was
        # introduced may have no assets at all. Bootstrap only those truly
        # empty organizations, using an active ORG_ADMIN from that same tenant.
        # The provisioner is deterministic and idempotent; existing user data
        # is never replaced.
        if organization_id:
            with engine.connect() as connection:
                demo_event_count = connection.execute(
                    text("""
                        SELECT COUNT(*)
                        FROM security_events
                        WHERE organization_id = :org
                          AND event_data->>'source' = 'NEXAGRAPH_DEMO'
                    """),
                    {"org": organization_id},
                ).scalar_one()
                vulnerability_mapping_count = connection.execute(
                    text("""
                        SELECT COUNT(*)
                        FROM asset_vulnerabilities av
                        JOIN assets_metadata am ON am.id = av.asset_id
                        WHERE am.organization_id = :org
                    """),
                    {"org": organization_id},
                ).scalar_one()

            # A missing demo marker or missing vulnerability mappings means
            # this tenant predates the complete demo catalogue. Re-running the
            # provisioner is safe: IDs are deterministic and all inserts are
            # conflict-safe; user-created records are retained.
            if int(demo_event_count or 0) == 0 or int(vulnerability_mapping_count or 0) == 0:
                with engine.begin() as connection:
                    tenant_admin = connection.execute(
                        text("""
                            SELECT u.id
                            FROM users u
                            JOIN roles r ON r.id = u.role_id
                            WHERE u.organization_id = :org
                              AND u.is_active = TRUE
                              AND r.name = 'ORG_ADMIN'
                            ORDER BY u.created_at, u.id
                            LIMIT 1
                        """),
                        {"org": organization_id},
                    ).scalar_one_or_none()
                    if tenant_admin:
                        provision_organization_demo_data(
                            db=connection,
                            organization_id=organization_id,
                            admin_user_id=tenant_admin,
                        )

        graph = graph_data(organization_id)
        return graph
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Could not load graph from the configured source.",
        ) from exc


@app.post("/assets", status_code=201)
def add_asset(
    asset: AssetInput,
    current_user: dict = Depends(require_roles("SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ANALYST")),
):
    organization_id = current_user.get("organization_id")
    if not organization_id:
        raise HTTPException(status_code=403, detail="An organization must be assigned before adding assets.")

    asset_id = asset.id.strip()
    if not asset_id:
        raise HTTPException(status_code=400, detail="Asset ID cannot be blank.")
    if asset.criticality not in ["Low", "Medium", "High", "Critical"]:
        raise HTTPException(status_code=400, detail="Invalid criticality.")
    if asset.exposed not in ["Yes", "No"]:
        raise HTTPException(status_code=400, detail="Exposed must be Yes or No.")
    if asset.compromised not in ["Yes", "No"]:
        raise HTTPException(status_code=400, detail="Compromised must be Yes or No.")

    try:
        with engine.begin() as connection:
            existing = connection.execute(
                text("""
                    SELECT id FROM assets_metadata
                    WHERE organization_id = :org
                      AND graph_asset_id = :graph_asset_id
                """),
                {"org": organization_id, "graph_asset_id": asset_id},
            ).first()
            if existing:
                raise HTTPException(status_code=409, detail=f"Asset ID '{asset_id}' already exists.")

            connection.execute(
                text("""
                    INSERT INTO assets_metadata (
                        id, organization_id, graph_asset_id, asset_name,
                        asset_type, ip_address, environment, criticality,
                        owner_id, exposed, compromised
                    )
                    VALUES (
                        :id, :org, :graph_asset_id, :name,
                        :type, CAST(:ip AS INET), 'CUSTOM', :criticality,
                        :owner_id, :exposed, :compromised
                    )
                """),
                {
                    "id": str(uuid4()),
                    "org": organization_id,
                    "graph_asset_id": asset_id,
                    "name": asset.name.strip(),
                    "type": asset.type.strip().upper(),
                    "ip": asset.ip.strip(),
                    "criticality": asset.criticality.upper(),
                    "owner_id": current_user["id"],
                    "exposed": asset.exposed,
                    "compromised": asset.compromised,
                },
            )

        record_audit_event(
            current_user, "ASSET_CREATED", "ASSET", asset_id,
            {"criticality": asset.criticality, "type": asset.type, "exposed": asset.exposed, "compromised": asset.compromised},
        )
        return {"message": "Asset added successfully.", "graph": graph_data(organization_id)}
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed to persist asset in PostgreSQL.")
        raise HTTPException(status_code=503, detail="Failed to save asset to the organization database.") from exc


@app.post("/connections", status_code=201)
def add_connection(
    connection: ConnectionInput,
    current_user: dict = Depends(require_roles("SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ANALYST")),
):
    organization_id = current_user.get("organization_id")
    if not organization_id:
        raise HTTPException(status_code=403, detail="An organization must be assigned before adding connections.")

    source = connection.source.strip()
    target = connection.target.strip()
    relationship = connection.relationship.strip().upper()
    if relationship == "CONNECTS":
        relationship = "CONNECTS_TO"
    if relationship not in {"CONNECTS_TO", "ALLOWS_TRAFFIC", "HOSTED_ON", "DEPENDS_ON", "PROTECTED_BY"}:
        raise HTTPException(status_code=400, detail="Unsupported network relationship type.")
    if source == target:
        raise HTTPException(status_code=400, detail="Source and target must be different assets.")

    try:
        with engine.begin() as db:
            endpoints = db.execute(
                text("""
                    SELECT id, graph_asset_id
                    FROM assets_metadata
                    WHERE organization_id = :org
                      AND graph_asset_id IN (:source, :target)
                """),
                {"org": organization_id, "source": source, "target": target},
            ).mappings().all()
            endpoint_ids = {row["graph_asset_id"]: row["id"] for row in endpoints}
            if source not in endpoint_ids or target not in endpoint_ids:
                raise HTTPException(status_code=404, detail="Source or target asset was not found in this organization.")

            existing = db.execute(
                text("""
                    SELECT id
                    FROM asset_network_relationships
                    WHERE organization_id = :org
                      AND source_asset_id = :source_id
                      AND target_asset_id = :target_id
                      AND relationship_type = :relationship
                      AND status = 'ACTIVE'
                    LIMIT 1
                """),
                {
                    "org": organization_id,
                    "source_id": endpoint_ids[source],
                    "target_id": endpoint_ids[target],
                    "relationship": relationship,
                },
            ).first()
            if existing:
                return {"message": "Connection already exists.", "graph": graph_data(organization_id)}

            db.execute(
                text("""
                    INSERT INTO asset_network_relationships (
                        organization_id, source_asset_id, target_asset_id,
                        relationship_type, protocol, direction, status, description
                    )
                    VALUES (
                        :org, :source_id, :target_id,
                        :relationship, :protocol, 'OUTBOUND', 'ACTIVE',
                        'Created from the NexaGraph Enterprise Attack Graph.'
                    )
                """),
                {
                    "org": organization_id,
                    "source_id": endpoint_ids[source],
                    "target_id": endpoint_ids[target],
                    "relationship": relationship,
                    "protocol": connection.protocol.strip().upper(),
                },
            )

        record_audit_event(
            current_user, "NETWORK_CONNECTION_CREATED", "NETWORK_CONNECTION",
            f"{source}->{target}", {"relationship": relationship, "protocol": connection.protocol.strip()},
        )
        return {"message": "Connection added successfully.", "graph": graph_data(organization_id)}
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed to persist network connection in PostgreSQL.")
        raise HTTPException(status_code=503, detail="Failed to save connection to the organization database.") from exc


# Update an existing asset
@app.put("/assets/{asset_id}")
def update_asset(
    asset_id: str,
    asset: AssetInput,
    current_user: dict = Depends(require_roles("SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ANALYST")),
):
    organization_id = current_user.get("organization_id")
    if not organization_id:
        raise HTTPException(status_code=403, detail="An organization must be assigned before updating assets.")
    if asset.id.strip() != asset_id:
        raise HTTPException(status_code=400, detail="Asset ID cannot be changed.")
    if asset.criticality not in ["Low", "Medium", "High", "Critical"]:
        raise HTTPException(status_code=400, detail="Invalid criticality.")
    if asset.exposed not in ["Yes", "No"] or asset.compromised not in ["Yes", "No"]:
        raise HTTPException(status_code=400, detail="Exposed and compromised must be Yes or No.")

    try:
        with engine.begin() as connection:
            result = connection.execute(
                text("""
                    UPDATE assets_metadata
                    SET asset_name = :name,
                        asset_type = :type,
                        ip_address = CAST(:ip AS INET),
                        criticality = :criticality,
                        exposed = :exposed,
                        compromised = :compromised,
                        updated_at = NOW()
                    WHERE organization_id = :org
                      AND graph_asset_id = :graph_asset_id
                    RETURNING id
                """),
                {
                    "org": organization_id,
                    "graph_asset_id": asset_id,
                    "name": asset.name.strip(),
                    "type": asset.type.strip().upper(),
                    "ip": asset.ip.strip(),
                    "criticality": asset.criticality.upper(),
                    "exposed": asset.exposed,
                    "compromised": asset.compromised,
                },
            ).first()
            if not result:
                raise HTTPException(status_code=404, detail="Asset not found.")

        record_audit_event(
            current_user, "ASSET_UPDATED", "ASSET", asset_id,
            {"criticality": asset.criticality, "exposed": asset.exposed, "compromised": asset.compromised},
        )
        return {"message": "Asset updated successfully.", "graph": graph_data(organization_id)}
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed to update PostgreSQL asset.")
        raise HTTPException(status_code=503, detail="Failed to update asset.") from exc



# Delete an asset and its connected relationships
@app.delete("/assets/{asset_id}")
def delete_asset(
    asset_id: str,
    current_user: dict = Depends(require_roles("SUPER_ADMIN", "ORG_ADMIN")),
):
    organization_id = current_user.get("organization_id")
    if not organization_id:
        raise HTTPException(status_code=403, detail="An organization must be assigned before deleting assets.")
    try:
        with engine.begin() as connection:
            deleted = connection.execute(
                text("""
                    DELETE FROM assets_metadata
                    WHERE organization_id = :org
                      AND graph_asset_id = :graph_asset_id
                    RETURNING id
                """),
                {"org": organization_id, "graph_asset_id": asset_id},
            ).first()
            if not deleted:
                raise HTTPException(status_code=404, detail="Asset not found.")

        record_audit_event(current_user, "ASSET_DELETED", "ASSET", asset_id)
        return {"message": "Asset and its connected relationships deleted successfully.", "graph": graph_data(organization_id)}
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed to delete PostgreSQL asset.")
        raise HTTPException(status_code=503, detail="Failed to delete asset.") from exc



# Delete connections between two assets for a specified relationship type
class DeleteConnectionInput(BaseModel):
    source: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=128)
    relationship: str = Field(min_length=1, max_length=40)


@app.delete("/connections")
def delete_connection(
    connection: DeleteConnectionInput,
    current_user: dict = Depends(require_roles("SUPER_ADMIN", "ORG_ADMIN")),
):
    organization_id = current_user.get("organization_id")
    if not organization_id:
        raise HTTPException(status_code=403, detail="An organization must be assigned before deleting connections.")

    relationship = connection.relationship.strip().upper()
    if relationship == "CONNECTS":
        relationship = "CONNECTS_TO"
    if relationship not in {"CONNECTS_TO", "ALLOWS_TRAFFIC", "HOSTED_ON", "DEPENDS_ON", "PROTECTED_BY"}:
        raise HTTPException(status_code=400, detail="Unsupported network relationship type.")

    try:
        with engine.begin() as db:
            result = db.execute(
                text("""
                    DELETE FROM asset_network_relationships nr
                    USING assets_metadata source, assets_metadata target
                    WHERE nr.organization_id = :org
                      AND source.id = nr.source_asset_id
                      AND target.id = nr.target_asset_id
                      AND source.organization_id = :org
                      AND target.organization_id = :org
                      AND source.graph_asset_id = :source
                      AND target.graph_asset_id = :target
                      AND nr.relationship_type = :relationship
                    RETURNING nr.id
                """),
                {
                    "org": organization_id,
                    "source": connection.source,
                    "target": connection.target,
                    "relationship": relationship,
                },
            ).first()
            if not result:
                raise HTTPException(status_code=404, detail="Connection not found.")

        record_audit_event(
            current_user, "NETWORK_CONNECTION_DELETED", "NETWORK_CONNECTION",
            f"{connection.source}->{connection.target}", {"relationship": relationship},
        )
        return {"message": "Connection deleted successfully.", "graph": graph_data(organization_id)}
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed to delete PostgreSQL network connection.")
        raise HTTPException(status_code=503, detail="Failed to delete connection.") from exc



# Shared path analysis and scoring are used by both regular analysis and
# remediation simulation, so before/after scores stay consistent.
MAX_PATH_DEPTH = 8
MAX_PATHS = 100
SCORING_NOTE = (
    "Prototype heuristic based on exposure, compromise, asset criticality, "
    "and path structure. Not a probability of a real attack."
)

# Only relationships that represent a potential network route are traversed
# by attack-path analysis. Contextual relationships are not network connectivity.
ATTACK_PATH_RELATIONSHIPS = {
    # Current Neo4j relationship types
    "CONNECTS_TO",
    "ALLOWS_TRAFFIC",

    # Backward compatibility with existing graph snapshots and tests
    "CONNECTS",
}



def build_remediation_recommendations(paths, nodes, limit=3):
    """Rank connections in residual attack paths for security review.

    Recommendations are triage suggestions, not proof of a vulnerability.
    This function never changes the database.
    """
    if not paths:
        return []

    try:
        limit = max(0, min(int(limit), 10))
    except (TypeError, ValueError):
        limit = 3

    if limit == 0:
        return []

    node_map = {node["id"]: node for node in nodes if "id" in node}
    edge_stats = {}

    for path in paths:
        try:
            risk = max(0, min(100, int(path.get("risk_score", 0))))
        except (TypeError, ValueError):
            risk = 0

        # Count each connection at most once per path.
        seen_in_path = set()

        for edge in path.get("connections", []):
            source = edge.get("source")
            target = edge.get("target")
            relationship = str(
                edge.get("relationship") or "CONNECTS"
            ).upper()

            if source is None or target is None:
                continue

            key = (source, target, relationship)

            if key in seen_in_path:
                continue
            seen_in_path.add(key)

            if key not in edge_stats:
                edge_stats[key] = {
                    "path_count": 0,
                    "weighted_score": 0,
                    "max_path_risk": 0,
                }

            stats = edge_stats[key]
            stats["path_count"] += 1
            stats["weighted_score"] += risk
            stats["max_path_risk"] = max(
                stats["max_path_risk"], risk
            )

    ranked = sorted(
        edge_stats.items(),
        key=lambda item: (
            item[1]["max_path_risk"],
            item[1]["path_count"],
            item[1]["weighted_score"],
        ),
        reverse=True,
    )

    recommendations = []

    for (source, target, relationship), stats in ranked[:limit]:
        source_node = node_map.get(source, {})
        target_node = node_map.get(target, {})

        recommendations.append({
            "action_type": "review-connection",
            "source_id": source,
            "source_name": source_node.get("name", str(source)),
            "destination_id": target,
            "destination_name": target_node.get("name", str(target)),
            "relationship": relationship,
            "paths_affected": stats["path_count"],
            "highest_path_risk": stats["max_path_risk"],
            "priority_score": stats["weighted_score"],
            "reason": (
                f"This connection appears in {stats['path_count']} "
                f"remaining qualifying path(s), including a path "
                f"scored {stats['max_path_risk']}/100. Review whether "
                "the access is required and restrict it if appropriate."
            ),
        })

    return recommendations



def analyze_graph_snapshot(nodes, edges, max_depth=MAX_PATH_DEPTH, max_paths=MAX_PATHS):
    """Analyze directed network paths on an in-memory graph snapshot without database writes."""
    node_map = {
        node["id"]: node
        for node in nodes
        if isinstance(node, dict) and node.get("id") is not None
    }
    adjacency = {node_id: [] for node_id in node_map}

    # Bound traversal even if callers supply invalid or unexpectedly large limits.
    try:
        max_depth = max(2, min(int(max_depth), 20))
    except (TypeError, ValueError):
        max_depth = MAX_PATH_DEPTH

    try:
        max_paths = max(1, min(int(max_paths), 1000))
    except (TypeError, ValueError):
        max_paths = MAX_PATHS

    for edge in edges:
        if not isinstance(edge, dict):
            continue

        source = edge.get("source")
        target = edge.get("target")
        relationship = str(edge.get("relationship") or "").strip().upper()

        # Do not treat vulnerability, event, ownership, or assignment links
        # as traversable network routes.
        if (
            source in adjacency
            and target in node_map
            and relationship in ATTACK_PATH_RELATIONSHIPS
        ):
            normalized_edge = dict(edge)
            normalized_edge["relationship"] = relationship
            adjacency[source].append(normalized_edge)

    sources = [
        node for node in node_map.values()
        if str(node.get("exposed", "No")).strip().lower() == "yes"
        or str(node.get("compromised", "No")).strip().lower() == "yes"
    ]
    targets = {
        node["id"] for node in node_map.values()
        if str(node.get("criticality", "")).strip().lower() == "critical"
    }

    paths = []
    limit_reached = False

    def calculate_score(path_nodes):
        score = 0
        if str(path_nodes[0].get("exposed", "No")).strip().lower() == "yes":
            score += 30
        if str(path_nodes[0].get("compromised", "No")).strip().lower() == "yes":
            score += 40

        # Preserve the existing prototype scoring formula.
        score += 30
        for node in path_nodes[1:-1]:
            level = str(node.get("criticality", "")).strip().lower()
            score += {"low": 2, "medium": 5, "high": 10, "critical": 15}.get(level, 0)
            if str(node.get("compromised", "No")).strip().lower() == "yes":
                score += 10
        return min(score, 100)

    def explore(current_id, path_ids, path_edges):
        nonlocal limit_reached

        if len(paths) >= max_paths:
            limit_reached = True
            return

        if current_id in targets and len(path_ids) > 1:
            path_nodes = [node_map[node_id] for node_id in path_ids]
            score = calculate_score(path_nodes)
            paths.append({
                "path": path_nodes,
                "connections": path_edges,
                "risk_score": score,
                "risk_level": (
                    "Critical" if score >= 80 else
                    "High" if score >= 60 else
                    "Medium" if score >= 35 else "Low"
                ),
            })
            return

        if len(path_ids) >= max_depth:
            return

        for edge in adjacency.get(current_id, []):
            next_id = edge.get("target")
            if next_id is None or next_id in path_ids:
                continue

            explore(next_id, path_ids + [next_id], path_edges + [edge])

            if len(paths) >= max_paths:
                limit_reached = True
                return

    for source in sources:
        explore(source["id"], [source["id"]], [])
        if len(paths) >= max_paths:
            limit_reached = True
            break

    paths.sort(key=lambda item: item["risk_score"], reverse=True)
    return {
        "paths": paths,
        "total_paths": len(paths),
        "max_paths_reached": limit_reached,
        "scoring_note": SCORING_NOTE,
        "traversable_relationships": sorted(ATTACK_PATH_RELATIONSHIPS),
    }


@app.get("/attack-paths")
def get_attack_paths(current_user: dict = Depends(get_current_user)):
    """Find directed paths from exposed/compromised assets to critical assets."""
    try:
        organization_id = None if current_user.get("role") == "SUPER_ADMIN" else current_user.get("organization_id")
        if not organization_id and current_user.get("role") != "SUPER_ADMIN":
            raise HTTPException(status_code=403, detail="Your account is not assigned to an organization.")
        data = graph_data(organization_id)
        return analyze_graph_snapshot(data["nodes"], data["edges"])
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Could not analyze attack paths.",
        ) from exc

class RemediationSimulationInput(BaseModel):
    action_type: str = Field(
        min_length=1,
        max_length=30,
        description="isolate-asset or remove-connection",
    )
    target_id: str | None = Field(default=None, max_length=128)
    source_id: str | None = Field(default=None, max_length=128)
    destination_id: str | None = Field(default=None, max_length=128)
    relationship: str | None = Field(default=None, max_length=40)


@app.post("/simulate-remediation")
def simulate_remediation(request: RemediationSimulationInput, current_user: dict = Depends(get_current_user)):
    """
    Simulate a remediation action on a temporary graph snapshot.
    Never changes Neo4j.
    """
    try:
        organization_id = None if current_user.get("role") == "SUPER_ADMIN" else current_user.get("organization_id")
        if not organization_id and current_user.get("role") != "SUPER_ADMIN":
            raise HTTPException(status_code=403, detail="Your account is not assigned to an organization.")
        data = graph_data(organization_id)
        original_nodes = data["nodes"]
        original_edges = data["edges"]

        # Copy the graph so the simulation cannot mutate the source data.
        simulated_nodes = [dict(node) for node in original_nodes]
        simulated_edges = [dict(edge) for edge in original_edges]

        if request.action_type == "isolate-asset":
            if not request.target_id:
                raise HTTPException(
                    status_code=400,
                    detail="target_id is required to isolate an asset.",
                )

            if not any(
                node["id"] == request.target_id
                for node in simulated_nodes
            ):
                raise HTTPException(
                    status_code=404,
                    detail="Asset to isolate was not found.",
                )

            # Remove the asset and all its incident connections
            # from this temporary graph only.
            simulated_nodes = [
                node for node in simulated_nodes
                if node["id"] != request.target_id
            ]
            simulated_edges = [
                edge for edge in simulated_edges
                if edge["source"] != request.target_id
                and edge["target"] != request.target_id
            ]

        elif request.action_type == "remove-connection":
            if not all([
                request.source_id,
                request.destination_id,
                request.relationship,
            ]):
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "source_id, destination_id and relationship "
                        "are required."
                    ),
                )

            relationship = request.relationship.strip().upper()

            if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,39}", relationship):
                raise HTTPException(
                    status_code=400,
                    detail="Invalid relationship type.",
                )

            matching = [
                edge for edge in simulated_edges
                if edge["source"] == request.source_id
                and edge["target"] == request.destination_id
                and str(edge.get("relationship", "")).upper()
                    == relationship
            ]

            if not matching:
                raise HTTPException(
                    status_code=404,
                    detail="The specified connection was not found.",
                )

            # Remove matching directed relationships from the snapshot.
            simulated_edges = [
                edge for edge in simulated_edges
                if not (
                    edge["source"] == request.source_id
                    and edge["target"] == request.destination_id
                    and str(edge.get("relationship", "")).upper()
                        == relationship
                )
            ]

        else:
            raise HTTPException(
                status_code=400,
                detail=(
                    "action_type must be isolate-asset "
                    "or remove-connection."
                ),
            )

        before = analyze_graph_snapshot(original_nodes, original_edges)
        after = analyze_graph_snapshot(simulated_nodes, simulated_edges)

        before_max = max(
            (path["risk_score"] for path in before["paths"]),
            default=0,
        )
        after_max = max(
            (path["risk_score"] for path in after["paths"]),
            default=0,
        )

        return {
            "action_type": request.action_type,
            "simulated_only": True,
            "database_modified": False,
            "before": before,
            "after": after,
            "paths_eliminated": max(
                0, before["total_paths"] - after["total_paths"]
            ),
            "highest_risk_before": before_max,
            "highest_risk_after": after_max,
            "risk_score_reduction": before_max - after_max,
            "recommendations": build_remediation_recommendations(
                after["paths"], simulated_nodes
            ),
            "scoring_note": (
                f"{SCORING_NOTE} Path enumeration is limited to depth "
                f"{MAX_PATH_DEPTH} and {MAX_PATHS} paths per analysis."
            ),
        }

    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Remediation simulation failed.",
        ) from exc
