CREATE TABLE IF NOT EXISTS process_events (

    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    pid INTEGER NOT NULL,

    process_name TEXT NOT NULL,

    process_user TEXT,

    process_created_at TIMESTAMPTZ NOT NULL,

    event_type VARCHAR(20) NOT NULL
        CHECK (event_type IN (
            'APPEARED',
            'DISAPPEARED'
        )),

    event_time TIMESTAMPTZ NOT NULL DEFAULT NOW()

);
