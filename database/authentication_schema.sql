
CREATE TABLE IF NOT EXISTS authentication_logs (

    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    username VARCHAR(255) NOT NULL,

    authenticated BOOLEAN NOT NULL,

    result VARCHAR(30) NOT NULL
        CHECK (result IN (
            'ACCESS_ACCEPT',
            'ACCESS_REJECT',
            'SERVER_TIMEOUT',
            'CONNECTION_ERROR',
            'UNEXPECTED_RESPONSE',
            'ERROR'
        )),

    event_time TIMESTAMPTZ NOT NULL DEFAULT NOW()

);

CREATE INDEX IF NOT EXISTS idx_auth_username
ON authentication_logs(username);

CREATE INDEX IF NOT EXISTS idx_auth_event_time
ON authentication_logs(event_time);
