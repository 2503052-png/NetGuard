CREATE TABLE IF NOT EXISTS file_integrity_baseline (

    path TEXT PRIMARY KEY,

    sha256 VARCHAR(64) NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()

);

CREATE TABLE IF NOT EXISTS file_integrity_events (

    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    path TEXT NOT NULL,

    event_type VARCHAR(20) NOT NULL
        CHECK (event_type IN (
            'MODIFIED',
            'MISSING',
            'UNREADABLE'
        )),

    expected_hash VARCHAR(64),

    observed_hash VARCHAR(64),

    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW()

);
