-- =====================================================
-- NexaGraph AI
-- Migration 005: Persist attack-surface state in PostgreSQL
-- PostgreSQL remains the source of truth for graph data.
-- =====================================================

ALTER TABLE assets_metadata
    ADD COLUMN IF NOT EXISTS exposed VARCHAR(3) NOT NULL DEFAULT 'No',
    ADD COLUMN IF NOT EXISTS compromised VARCHAR(3) NOT NULL DEFAULT 'No';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'chk_assets_exposed'
    ) THEN
        ALTER TABLE assets_metadata
            ADD CONSTRAINT chk_assets_exposed
            CHECK (exposed IN ('Yes', 'No'));
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'chk_assets_compromised'
    ) THEN
        ALTER TABLE assets_metadata
            ADD CONSTRAINT chk_assets_compromised
            CHECK (compromised IN ('Yes', 'No'));
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_assets_org_graph_id
    ON assets_metadata (organization_id, graph_asset_id);

CREATE INDEX IF NOT EXISTS idx_network_org_status
    ON asset_network_relationships (organization_id, status);
