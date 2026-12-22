
CREATE TABLE IF NOT EXISTS devices (

    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    mac_address MACADDR NOT NULL UNIQUE,

    ip_address INET NOT NULL,

    device_name VARCHAR(100),

    role VARCHAR(20) NOT NULL DEFAULT 'UNKNOWN'
        CHECK (role IN (
            'STAFF', 'STUDENT', 'GUEST', 'UNKNOWN'
        )),

    authorization_status VARCHAR(20) NOT NULL DEFAULT 'PENDING'
        CHECK (authorization_status IN (
            'PENDING', 'APPROVED', 'REJECTED'
        )),

    status VARCHAR(20) NOT NULL DEFAULT 'UNKNOWN'
        CHECK (status IN (
            'ONLINE', 'OFFLINE', 'UNKNOWN'
        )),

    first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    risk_score INTEGER NOT NULL DEFAULT 0
        CHECK (risk_score BETWEEN 0 AND 100)

);

