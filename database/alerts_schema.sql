CREATE TABLE IF NOT EXISTS security_alerts (

    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    dedup_key VARCHAR(64) NOT NULL UNIQUE,

    source VARCHAR(30) NOT NULL,

    alert_type VARCHAR(50) NOT NULL,

    severity VARCHAR(10) NOT NULL
        CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH')),

    description TEXT NOT NULL,

    observation_count INTEGER NOT NULL DEFAULT 1,

    first_seen TIMESTAMPTZ NOT NULL,

    last_seen TIMESTAMPTZ NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    status VARCHAR(20) NOT NULL DEFAULT 'OPEN'
        CHECK (status IN (
            'OPEN',
            'ACKNOWLEDGED',
            'RESOLVED'
        ))

);
