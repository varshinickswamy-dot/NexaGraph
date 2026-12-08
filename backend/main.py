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


@asynccontextmanager
async def lifespan(app: FastAPI):
    global driver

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
        return {"status": "healthy", "neo4j": "fallback-local-csv"}

    try:
        driver.verify_connectivity()
        return {"status": "healthy", "neo4j": "connected"}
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

        graph = graph_data(organization_id)

        # PostgreSQL is the source of truth for enterprise assets and
        # relationships. If the organization's Neo4j projection is empty,
        # repair that projection from the existing synchronization services.
        # This is scoped to the authenticated organization and only runs on
        # an empty graph, so normal graph reads stay unchanged.
        if driver is not None and not graph.get("nodes"):
            try:
                from backend.sync_assets import synchronize_assets
                from backend.sync_network_relationships import synchronize_network_relationships

                asset_sync = synchronize_assets(organization_id)
                if asset_sync.get("synchronized", 0):
                    synchronize_network_relationships(organization_id)
                    graph = graph_data(organization_id)
            except Exception:
                logger.exception(
                    "Automatic graph synchronization failed for organization %s",
                    organization_id or "ALL",
                )

        return graph
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Could not load graph from the configured source.",
        ) from exc


@app.post("/assets", status_code=201)
def add_asset(asset: AssetInput, current_user: dict = Depends(require_roles("SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ANALYST"))):
    organization_id = current_user.get("organization_id")
    if not organization_id:
        raise HTTPException(status_code=403, detail="An organization must be selected for asset changes.")

    asset_id = asset.id.strip()
    if not asset_id:
        raise HTTPException(400, "Asset ID cannot be blank.")

    if asset.criticality not in ["Low", "Medium", "High", "Critical"]:
        raise HTTPException(400, "Invalid criticality.")

    if asset.exposed not in ["Yes", "No"]:
        raise HTTPException(400, "Exposed must be Yes or No.")

    if asset.compromised not in ["Yes", "No"]:
        raise HTTPException(400, "Compromised must be Yes or No.")

    try:
        if driver is None:
            ensure_fallback_graph()
            if any(node["id"] == asset_id and str(node.get("organization_id")) == str(organization_id) for node in GRAPH_STATE["nodes"]):
                raise HTTPException(status_code=409, detail=f"Asset ID '{asset_id}' already exists.")
            GRAPH_STATE["nodes"].append({
                "id": asset_id,
                "name": asset.name.strip(),
                "type": asset.type.strip(),
                "ip": asset.ip.strip(),
                "criticality": asset.criticality,
                "exposed": asset.exposed,
                "compromised": asset.compromised,
                "organization_id": organization_id,
            })
            record_audit_event(current_user, "ASSET_CREATED", "ASSET", asset_id, {"criticality": asset.criticality, "type": asset.type})
            return {"message": "Asset added successfully.", "graph": graph_data(organization_id)}

        with driver.session() as session:
            result = session.run("""
                MATCH (existing:Asset {id: $id, organization_id: $organization_id})
                RETURN existing
            """, id=asset_id, organization_id=organization_id).single()

            if result:
                raise HTTPException(
                    status_code=409,
                    detail=f"Asset ID '{asset_id}' already exists.",
                )

            session.run("""
                CREATE (a:Asset {
                    id: $id,
                    name: $name,
                    type: $type,
                    ip: $ip,
                    criticality: $criticality,
                    exposed: $exposed,
                    compromised: $compromised,
                    graph_key: $id,
                    organization_id: $organization_id
                })
            """, **{
                **asset.model_dump(),
                "organization_id": organization_id,
                "id": asset_id,
                "name": asset.name.strip(),
                "type": asset.type.strip(),
                "ip": asset.ip.strip(),
            })

        record_audit_event(current_user, "ASSET_CREATED", "ASSET", asset_id, {"criticality": asset.criticality, "type": asset.type})
        return {"message": "Asset added successfully.", "graph": graph_data(organization_id)}

    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(503, "Failed to save asset to Neo4j.") from exc


@app.post("/connections", status_code=201)
def add_connection(connection: ConnectionInput, current_user: dict = Depends(require_roles("SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ANALYST"))):
    organization_id = current_user.get("organization_id")
    if not organization_id:
        raise HTTPException(status_code=403, detail="An organization must be selected for network changes.")

    source = connection.source.strip()
    target = connection.target.strip()
    relationship = connection.relationship.strip().upper()

    if relationship not in {"CONNECTS_TO", "ALLOWS_TRAFFIC", "CONNECTS"}:
        raise HTTPException(status_code=400, detail="Unsupported network relationship type.")

    if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,39}", relationship):
        raise HTTPException(400, "Use letters, numbers and underscores for the relationship.")

    if source == target:
        raise HTTPException(400, "Source and target must be different assets.")

    try:
        if driver is None:
            ensure_fallback_graph()
            if not any(node["id"] == source and str(node.get("organization_id")) == str(organization_id) for node in GRAPH_STATE["nodes"]):
                raise HTTPException(status_code=404, detail="Source or target asset was not found.")
            if not any(node["id"] == target and str(node.get("organization_id")) == str(organization_id) for node in GRAPH_STATE["nodes"]):
                raise HTTPException(status_code=404, detail="Source or target asset was not found.")

            if any(
                edge["source"] == source
                and edge["target"] == target
                and edge["relationship"] == relationship
                and str(edge.get("organization_id")) == str(organization_id)
                for edge in GRAPH_STATE["edges"]
            ):
                return {"message": "Connection already exists.", "graph": graph_data(organization_id)}

            GRAPH_STATE["edges"].append({
                "source": source,
                "target": target,
                "relationship": relationship,
                "protocol": connection.protocol.strip(),
                "organization_id": organization_id,
            })
            return {"message": "Connection added successfully.", "graph": graph_data(organization_id)}

        with driver.session() as session:
            result = session.run("""
                MATCH (a:Asset)
                WHERE coalesce(a.graph_key, a.id) = $source
                  AND a.organization_id = $organization_id
                MATCH (b:Asset)
                WHERE coalesce(b.graph_key, b.id) = $target
                  AND b.organization_id = $organization_id
                RETURN coalesce(a.graph_key, a.id) AS source,
                       coalesce(b.graph_key, b.id) AS target
            """, source=source, target=target, organization_id=organization_id).single()

            if not result:
                raise HTTPException(
                    status_code=404,
                    detail="Source or target asset was not found.",
                )

            session.run(f"""
                MATCH (a:Asset)
                WHERE coalesce(a.graph_key, a.id) = $source
                  AND a.organization_id = $organization_id
                MATCH (b:Asset)
                WHERE coalesce(b.graph_key, b.id) = $target
                  AND b.organization_id = $organization_id
                CREATE (a)-[r:{relationship} {{
                    protocol: $protocol
                }}]->(b)
            """, source=source, target=target, protocol=connection.protocol.strip(), organization_id=organization_id)

        record_audit_event(current_user, "NETWORK_CONNECTION_CREATED", "NETWORK_CONNECTION", f"{source}->{target}", {"relationship": relationship, "protocol": connection.protocol.strip()})
        return {
            "message": "Connection added successfully.",
            "graph": graph_data(organization_id),
        }

    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(503, "Failed to save connection to Neo4j.") from exc


# Update an existing asset
@app.put("/assets/{asset_id}")
def update_asset(asset_id: str, asset: AssetInput, current_user: dict = Depends(require_roles("SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ANALYST"))):
    organization_id = current_user.get("organization_id")
    if not organization_id:
        raise HTTPException(status_code=403, detail="An organization must be selected for asset changes.")

    if asset.id.strip() != asset_id:
        raise HTTPException(
            status_code=400,
            detail="Asset ID cannot be changed."
        )

    if asset.criticality not in ["Low", "Medium", "High", "Critical"]:
        raise HTTPException(status_code=400, detail="Invalid criticality.")

    if asset.exposed not in ["Yes", "No"]:
        raise HTTPException(status_code=400, detail="Invalid exposed value.")

    if asset.compromised not in ["Yes", "No"]:
        raise HTTPException(status_code=400, detail="Invalid compromised value.")

    try:
        if driver is None:
            ensure_fallback_graph()
            for index, node in enumerate(GRAPH_STATE["nodes"]):
                if node["id"] == asset_id and str(node.get("organization_id")) == str(organization_id):
                    GRAPH_STATE["nodes"][index] = {
                        "id": asset_id,
                        "name": asset.name.strip(),
                        "type": asset.type.strip(),
                        "ip": asset.ip.strip(),
                        "criticality": asset.criticality,
                        "exposed": asset.exposed,
                        "compromised": asset.compromised,
                        "organization_id": organization_id,
                    }
                    return {"message": "Asset updated successfully.", "graph": graph_data(organization_id)}
            raise HTTPException(status_code=404, detail="Asset not found.")

        with driver.session() as session:
            result = session.run("""
                MATCH (a:Asset)
                WHERE (a.graph_key = $id OR a.id = $id)
                  AND a.organization_id = $organization_id
                WITH a
                LIMIT 1
                SET a.name = $name,
                    a.type = $type,
                    a.ip = $ip,
                    a.criticality = $criticality,
                    a.exposed = $exposed,
                    a.compromised = $compromised
                RETURN coalesce(a.graph_key, a.id) AS id
            """, **asset.model_dump(), organization_id=organization_id).single()

            if not result:
                raise HTTPException(status_code=404, detail="Asset not found.")

        record_audit_event(current_user, "ASSET_UPDATED", "ASSET", asset_id, {"criticality": asset.criticality, "exposed": asset.exposed, "compromised": asset.compromised})
        return {
            "message": "Asset updated successfully.",
            "graph": graph_data(organization_id)
        }

    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Failed to update asset."
        ) from exc


# Delete an asset and its connected relationships
@app.delete("/assets/{asset_id}")
def delete_asset(asset_id: str, current_user: dict = Depends(require_roles("SUPER_ADMIN", "ORG_ADMIN"))):
    organization_id = current_user.get("organization_id")
    if not organization_id:
        raise HTTPException(status_code=403, detail="An organization must be selected for asset changes.")

    try:
        if driver is None:
            ensure_fallback_graph()
            original_length = len(GRAPH_STATE["nodes"])
            GRAPH_STATE["nodes"] = [
                node for node in GRAPH_STATE["nodes"]
                if not (node["id"] == asset_id and str(node.get("organization_id")) == str(organization_id))
            ]
            GRAPH_STATE["edges"] = [
                edge for edge in GRAPH_STATE["edges"]
                if edge.get("organization_id") != organization_id
                or (edge["source"] != asset_id and edge["target"] != asset_id)
            ]
            if len(GRAPH_STATE["nodes"]) == original_length:
                raise HTTPException(status_code=404, detail="Asset not found.")
            return {
                "message": "Asset and its connections deleted successfully.",
                "graph": graph_data(organization_id)
            }

        with driver.session() as session:
            result = session.run("""
                MATCH (a:Asset)
                WHERE coalesce(a.graph_key, a.id) = $id
                  AND a.organization_id = $organization_id
                DETACH DELETE a
                RETURN count(*) AS deleted
            """, id=asset_id, organization_id=organization_id).single()

            if not result or result["deleted"] == 0:
                raise HTTPException(status_code=404, detail="Asset not found.")

        record_audit_event(current_user, "ASSET_DELETED", "ASSET", asset_id)
        return {
            "message": "Asset and its connections deleted successfully.",
            "graph": graph_data(organization_id)
        }

    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Failed to delete asset."
        ) from exc


# Delete connections between two assets for a specified relationship type
class DeleteConnectionInput(BaseModel):
    source: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=128)
    relationship: str = Field(min_length=1, max_length=40)


@app.delete("/connections")
def delete_connection(connection: DeleteConnectionInput, current_user: dict = Depends(require_roles("SUPER_ADMIN", "ORG_ADMIN"))):
    import re

    organization_id = current_user.get("organization_id")
    if not organization_id:
        raise HTTPException(status_code=403, detail="An organization must be selected for network changes.")

    relationship = connection.relationship.strip().upper()

    if relationship not in {"CONNECTS_TO", "ALLOWS_TRAFFIC", "CONNECTS"}:
        raise HTTPException(status_code=400, detail="Unsupported network relationship type.")

    if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,39}", relationship):
        raise HTTPException(
            status_code=400,
            detail="Invalid relationship type."
        )

    try:
        if driver is None:
            ensure_fallback_graph()
            original_length = len(GRAPH_STATE["edges"])
            GRAPH_STATE["edges"] = [
                edge for edge in GRAPH_STATE["edges"]
                if not (
                    edge["source"] == connection.source
                    and edge["target"] == connection.target
                    and edge["relationship"] == relationship
                    and str(edge.get("organization_id")) == str(organization_id)
                )
            ]
            if len(GRAPH_STATE["edges"]) == original_length:
                raise HTTPException(status_code=404, detail="Connection not found.")
            return {"message": "Connection deleted successfully.", "graph": graph_data(organization_id)}

        with driver.session() as session:
            result = session.run(f"""
                MATCH (a:Asset)
                WHERE coalesce(a.graph_key, a.id) = $source
                  AND a.organization_id = $organization_id
                MATCH (b:Asset)
                WHERE coalesce(b.graph_key, b.id) = $target
                  AND b.organization_id = $organization_id
                MATCH (a)-[r:{relationship}]->(b)
                WITH collect(r) AS relationships
                FOREACH (rel IN relationships | DELETE rel)
                RETURN size(relationships) AS deleted
            """,
                source=connection.source,
                target=connection.target,
                organization_id=organization_id
            ).single()

            if not result or result["deleted"] == 0:
                raise HTTPException(
                    status_code=404,
                    detail="Connection not found."
                )

        record_audit_event(current_user, "NETWORK_CONNECTION_DELETED", "NETWORK_CONNECTION", f"{connection.source}->{connection.target}", {"relationship": relationship})
        return {
            "message": "Connection deleted successfully.",
            "graph": graph_data(organization_id)
        }

    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Failed to delete connection."
        ) from exc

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
